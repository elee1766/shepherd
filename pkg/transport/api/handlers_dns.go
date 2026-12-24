package api

import (
	"context"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/elee1766/shepherd/pkg/control/auth"
	sdns "github.com/elee1766/shepherd/pkg/dataplane/dns"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/storage/store"
)

type SetDNSPauseRequest struct {
	Scope           string `json:"scope,omitempty" doc:"Pause scope: global, device:<id>, or group:<name>"`
	DurationSeconds int    `json:"duration_seconds" doc:"Pause duration in seconds (1 to 86400)"`
	Reason          string `json:"reason,omitempty" doc:"Optional reason for pausing blocking"`
}

type ClearedResponse struct {
	Cleared string `json:"cleared"`
}

type TestDomainRequest struct {
	Domain   string `json:"domain" doc:"Domain name to test"`
	QType    string `json:"qtype,omitempty" doc:"DNS query type (default A)"`
	ClientIP string `json:"client_ip,omitempty" doc:"Optional client IP for per-client policy simulation"`
}

func (s *Server) registerDNSRoutes() {
	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "getDNSConfig",
		Method:      http.MethodGet,
		Path:        "/api/v1/dns/config",
		Summary:     "Get DNS resolver, TLS, and blocking configuration",
		Description: "Required scope: readonly.",
		Tags:        []string{"DNS"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body model.DNSConfig }, error) {
		st, _ := s.deps.Registry.State()
		return &struct{ Body model.DNSConfig }{Body: st.DNS}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID:      "updateDNSConfig",
		Method:           http.MethodPut,
		Path:             "/api/v1/dns/config",
		Summary:          "Update DNS resolver, TLS, and blocking configuration",
		Description:      "Required scope: admin.",
		Tags:             []string{"DNS"},
		Security:         authSecurity,
		Middlewares:      s.requireScope(auth.ScopeAdmin),
		SkipValidateBody: true,
	}, func(ctx context.Context, in *struct{ Body model.DNSConfig }) (*struct{ Body model.DNSConfig }, error) {
		_, err := s.deps.Registry.Mutate(ctx, actorFromCtx(ctx), "update dns config", func(st *model.DesiredState) error {
			st.DNS = in.Body
			return nil
		})
		if err != nil {
			return nil, mutationErr(err)
		}
		return &struct{ Body model.DNSConfig }{Body: in.Body}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "listDNSRecords",
		Method:      http.MethodGet,
		Path:        "/api/v1/dns/records",
		Summary:     "List custom local DNS records",
		Description: "Required scope: readonly.",
		Tags:        []string{"DNS"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body []model.DNSRecord }, error) {
		st, _ := s.deps.Registry.State()
		return &struct{ Body []model.DNSRecord }{Body: nonNilSlice(st.DNS.CustomRecords)}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID:      "createDNSRecord",
		Method:           http.MethodPost,
		Path:             "/api/v1/dns/records",
		Summary:          "Create or update a custom local DNS record",
		Description:      "Required scope: admin.",
		Tags:             []string{"DNS"},
		Security:         authSecurity,
		Middlewares:      s.requireScope(auth.ScopeAdmin),
		SkipValidateBody: true,
	}, func(ctx context.Context, in *struct{ Body model.DNSRecord }) (*struct{ Body model.DNSRecord }, error) {
		return s.upsertDNSRecord(ctx, "", in.Body)
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID:      "updateDNSRecord",
		Method:           http.MethodPut,
		Path:             "/api/v1/dns/records/{id}",
		Summary:          "Update a custom local DNS record by ID",
		Description:      "Required scope: admin.",
		Tags:             []string{"DNS"},
		Security:         authSecurity,
		Middlewares:      s.requireScope(auth.ScopeAdmin),
		SkipValidateBody: true,
	}, func(ctx context.Context, in *struct {
		ID   string `path:"id"`
		Body model.DNSRecord
	}) (*struct{ Body model.DNSRecord }, error) {
		return s.upsertDNSRecord(ctx, in.ID, in.Body)
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "deleteDNSRecord",
		Method:      http.MethodDelete,
		Path:        "/api/v1/dns/records/{id}",
		Summary:     "Delete a custom local DNS record by ID",
		Description: "Required scope: admin.",
		Tags:        []string{"DNS"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeAdmin),
	}, func(ctx context.Context, in *PathIDInput) (*struct{ Body DeletedResponse }, error) {
		_, err := s.deps.Registry.Mutate(ctx, actorFromCtx(ctx), "delete dns record "+in.ID, func(st *model.DesiredState) error {
			idx := -1
			for i, rec := range st.DNS.CustomRecords {
				if rec.ID == in.ID {
					idx = i
					break
				}
			}
			if idx == -1 {
				return store.ErrNotFound
			}
			st.DNS.CustomRecords = append(st.DNS.CustomRecords[:idx], st.DNS.CustomRecords[idx+1:]...)
			return nil
		})
		if err != nil {
			return nil, mutationErr(err)
		}
		return &struct{ Body DeletedResponse }{Body: DeletedResponse{Deleted: in.ID}}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "listBlocklists",
		Method:      http.MethodGet,
		Path:        "/api/v1/dns/blocklists",
		Summary:     "List configured DNS blocklists and live rule counts",
		Description: "Required scope: readonly.",
		Tags:        []string{"DNS"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body []sdns.BlocklistInfo }, error) {
		if s.deps.DNS != nil {
			return &struct{ Body []sdns.BlocklistInfo }{Body: nonNilSlice(s.deps.DNS.BlocklistStatus())}, nil
		}
		st, _ := s.deps.Registry.State()
		out := make([]sdns.BlocklistInfo, 0, len(st.DNS.Blocklists))
		for _, bl := range st.DNS.Blocklists {
			out = append(out, sdns.BlocklistInfo{Blocklist: bl})
		}
		return &struct{ Body []sdns.BlocklistInfo }{Body: out}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID:      "createBlocklist",
		Method:           http.MethodPost,
		Path:             "/api/v1/dns/blocklists",
		Summary:          "Create or update a DNS blocklist subscription",
		Description:      "Required scope: admin.",
		Tags:             []string{"DNS"},
		Security:         authSecurity,
		Middlewares:      s.requireScope(auth.ScopeAdmin),
		SkipValidateBody: true,
	}, func(ctx context.Context, in *struct{ Body model.Blocklist }) (*struct{ Body model.Blocklist }, error) {
		return s.upsertBlocklist(ctx, "", in.Body)
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID:      "updateBlocklist",
		Method:           http.MethodPut,
		Path:             "/api/v1/dns/blocklists/{id}",
		Summary:          "Update a DNS blocklist subscription by ID",
		Description:      "Required scope: admin.",
		Tags:             []string{"DNS"},
		Security:         authSecurity,
		Middlewares:      s.requireScope(auth.ScopeAdmin),
		SkipValidateBody: true,
	}, func(ctx context.Context, in *struct {
		ID   string `path:"id"`
		Body model.Blocklist
	}) (*struct{ Body model.Blocklist }, error) {
		return s.upsertBlocklist(ctx, in.ID, in.Body)
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "deleteBlocklist",
		Method:      http.MethodDelete,
		Path:        "/api/v1/dns/blocklists/{id}",
		Summary:     "Delete a DNS blocklist subscription by ID",
		Description: "Required scope: admin.",
		Tags:        []string{"DNS"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeAdmin),
	}, func(ctx context.Context, in *PathIDInput) (*struct{ Body DeletedResponse }, error) {
		_, err := s.deps.Registry.Mutate(ctx, actorFromCtx(ctx), "delete blocklist "+in.ID, func(st *model.DesiredState) error {
			idx := -1
			for i, bl := range st.DNS.Blocklists {
				if bl.ID == in.ID {
					idx = i
					break
				}
			}
			if idx == -1 {
				return store.ErrNotFound
			}
			st.DNS.Blocklists = append(st.DNS.Blocklists[:idx], st.DNS.Blocklists[idx+1:]...)
			return nil
		})
		if err != nil {
			return nil, mutationErr(err)
		}
		return &struct{ Body DeletedResponse }{Body: DeletedResponse{Deleted: in.ID}}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "refreshBlocklists",
		Method:      http.MethodPost,
		Path:        "/api/v1/dns/blocklists/refresh",
		Summary:     "Fetch and recompile all enabled DNS blocklists immediately",
		Description: "Required scope: admin.",
		Tags:        []string{"DNS"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeAdmin),
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body []sdns.BlocklistInfo }, error) {
		if s.deps.DNS == nil {
			return nil, huma.Error503ServiceUnavailable("dns subsystem not active")
		}
		if err := s.deps.DNS.RefreshBlocklists(ctx); err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		return &struct{ Body []sdns.BlocklistInfo }{Body: nonNilSlice(s.deps.DNS.BlocklistStatus())}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "listDNSPauses",
		Method:      http.MethodGet,
		Path:        "/api/v1/dns/pauses",
		Summary:     "List active temporary DNS blocking pauses",
		Description: "Required scope: readonly.",
		Tags:        []string{"DNS"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body []model.DNSPause }, error) {
		return &struct{ Body []model.DNSPause }{Body: nonNilSlice(s.deps.Registry.Ephemeral().ActiveDNSPauses())}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "setDNSPause",
		Method:      http.MethodPost,
		Path:        "/api/v1/dns/pauses",
		Summary:     "Temporarily pause DNS blocking globally or for a device/group",
		Description: "Required scope: admin.",
		Tags:        []string{"DNS"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeAdmin),
	}, func(ctx context.Context, in *struct{ Body SetDNSPauseRequest }) (*struct{ Body model.DNSPause }, error) {
		scope := in.Body.Scope
		if scope == "" {
			scope = "global"
		}
		if in.Body.DurationSeconds <= 0 || in.Body.DurationSeconds > 86400 {
			return nil, huma.Error400BadRequest("duration_seconds must be between 1 and 86400")
		}
		p := s.deps.Registry.Ephemeral().SetDNSPause(scope, time.Duration(in.Body.DurationSeconds)*time.Second, in.Body.Reason, actorFromCtx(ctx))
		return &struct{ Body model.DNSPause }{Body: p}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "clearDNSPause",
		Method:      http.MethodDelete,
		Path:        "/api/v1/dns/pauses/{scope}",
		Summary:     "Resume DNS blocking for a paused scope immediately",
		Description: "Required scope: admin.",
		Tags:        []string{"DNS"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeAdmin),
	}, func(ctx context.Context, in *struct {
		Scope string `path:"scope"`
	}) (*struct{ Body ClearedResponse }, error) {
		s.deps.Registry.Ephemeral().ClearDNSPause(in.Scope)
		return &struct{ Body ClearedResponse }{Body: ClearedResponse{Cleared: in.Scope}}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "queryDNSLog",
		Method:      http.MethodGet,
		Path:        "/api/v1/dns/queries",
		Summary:     "Query the DNS query log with optional filters",
		Description: "Required scope: readonly.",
		Tags:        []string{"DNS"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, in *struct {
		ClientIP string `query:"client_ip"`
		DeviceID string `query:"device_id"`
		Domain   string `query:"domain"`
		Action   string `query:"action"`
		Limit    int    `query:"limit"`
		Offset   int    `query:"offset"`
	}) (*struct{ Body []model.DNSQueryEntry }, error) {
		entries, err := s.deps.Stores.Telemetry.QueryDNSLog(ctx, store.DNSQueryFilter{
			ClientIP: in.ClientIP,
			DeviceID: in.DeviceID,
			Domain:   in.Domain,
			Action:   in.Action,
			Limit:    in.Limit,
			Offset:   in.Offset,
		})
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		return &struct{ Body []model.DNSQueryEntry }{Body: nonNilSlice(entries)}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "getDNSStats",
		Method:      http.MethodGet,
		Path:        "/api/v1/dns/stats",
		Summary:     "Get aggregate DNS resolver, blocking, upstream, and TLS statistics",
		Description: "Required scope: readonly.",
		Tags:        []string{"DNS"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body sdns.StatsSnapshot }, error) {
		if s.deps.DNS == nil {
			return &struct{ Body sdns.StatsSnapshot }{
				Body: sdns.StatsSnapshot{
					Upstreams:  []sdns.UpstreamHealth{},
					TopDomains: []sdns.RankedCount{},
					TopBlocked: []sdns.RankedCount{},
					TopClients: []sdns.RankedCount{},
				},
			}, nil
		}
		snap := s.deps.DNS.Stats()
		snap.Upstreams = nonNilSlice(snap.Upstreams)
		snap.TopDomains = nonNilSlice(snap.TopDomains)
		snap.TopBlocked = nonNilSlice(snap.TopBlocked)
		snap.TopClients = nonNilSlice(snap.TopClients)
		return &struct{ Body sdns.StatsSnapshot }{Body: snap}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "getDNSDeviceStats",
		Method:      http.MethodGet,
		Path:        "/api/v1/dns/devices",
		Summary:     "Get per-device DNS query and block rate statistics",
		Description: "Required scope: readonly.",
		Tags:        []string{"DNS"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body []sdns.DeviceDNSStats }, error) {
		if s.deps.DNS == nil {
			return &struct{ Body []sdns.DeviceDNSStats }{Body: []sdns.DeviceDNSStats{}}, nil
		}
		return &struct{ Body []sdns.DeviceDNSStats }{Body: nonNilSlice(s.deps.DNS.DeviceStats())}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "testDomain",
		Method:      http.MethodPost,
		Path:        "/api/v1/dns/test",
		Summary:     "Simulate DNS resolution and filter rule evaluation for a domain",
		Description: "Required scope: readonly.",
		Tags:        []string{"DNS"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, in *struct{ Body TestDomainRequest }) (*struct{ Body sdns.TestResult }, error) {
		if s.deps.DNS == nil {
			return nil, huma.Error503ServiceUnavailable("dns subsystem not active")
		}
		res, err := s.deps.DNS.TestDomain(ctx, in.Body.Domain, in.Body.QType, in.Body.ClientIP)
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		res.Answers = nonNilSlice(res.Answers)
		return &struct{ Body sdns.TestResult }{Body: res}, nil
	})
}

func (s *Server) upsertDNSRecord(ctx context.Context, pathID string, rec model.DNSRecord) (*struct{ Body model.DNSRecord }, error) {
	if pathID != "" {
		rec.ID = pathID
	}
	if rec.ID == "" {
		rec.ID = uuid.NewString()
	}
	_, err := s.deps.Registry.Mutate(ctx, actorFromCtx(ctx), "upsert dns record "+rec.Domain, func(st *model.DesiredState) error {
		for i := range st.DNS.CustomRecords {
			if st.DNS.CustomRecords[i].ID == rec.ID {
				st.DNS.CustomRecords[i] = rec
				return nil
			}
		}
		st.DNS.CustomRecords = append(st.DNS.CustomRecords, rec)
		return nil
	})
	if err != nil {
		return nil, mutationErr(err)
	}
	return &struct{ Body model.DNSRecord }{Body: rec}, nil
}

func (s *Server) upsertBlocklist(ctx context.Context, pathID string, bl model.Blocklist) (*struct{ Body model.Blocklist }, error) {
	if pathID != "" {
		bl.ID = pathID
	}
	if bl.ID == "" {
		bl.ID = uuid.NewString()
	}
	_, err := s.deps.Registry.Mutate(ctx, actorFromCtx(ctx), "upsert blocklist "+bl.Name, func(st *model.DesiredState) error {
		for i := range st.DNS.Blocklists {
			if st.DNS.Blocklists[i].ID == bl.ID {
				st.DNS.Blocklists[i] = bl
				return nil
			}
		}
		st.DNS.Blocklists = append(st.DNS.Blocklists, bl)
		return nil
	})
	if err != nil {
		return nil, mutationErr(err)
	}
	return &struct{ Body model.Blocklist }{Body: bl}, nil
}
