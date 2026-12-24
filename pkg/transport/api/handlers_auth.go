package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/elee1766/shepherd/pkg/control/auth"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/storage/store"
)

type HealthResponse struct {
	Status     string    `json:"status"`
	Version    string    `json:"version"`
	RevisionID int64     `json:"revision_id"`
	Time       time.Time `json:"time"`
}

type AuthStatusResponse struct {
	NeedsSetup    bool            `json:"needs_setup"`
	Authenticated bool            `json:"authenticated"`
	Principal     *auth.Principal `json:"principal,omitempty"`
}

type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type AuthUserResponse struct {
	User *model.User `json:"user"`
}

type CreateUserRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Role     string `json:"role,omitempty"`
}

type CreateTokenRequest struct {
	Name          string `json:"name"`
	Scope         string `json:"scope,omitempty"`
	ExpiresInDays int    `json:"expires_in_days,omitempty"`
}

type CreateTokenResponse struct {
	Token string          `json:"token"`
	Meta  *model.APIToken `json:"meta"`
}

func (s *Server) registerAuthRoutes() {
	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "getHealth",
		Method:      http.MethodGet,
		Path:        "/api/v1/health",
		Summary:     "Check daemon health and active configuration revision",
		Tags:        []string{"Health"},
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body HealthResponse }, error) {
		_, revID := s.deps.Registry.State()
		return &struct{ Body HealthResponse }{
			Body: HealthResponse{
				Status:     "ok",
				Version:    s.deps.Version,
				RevisionID: revID,
				Time:       time.Now().UTC(),
			},
		}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "getAuthStatus",
		Method:      http.MethodGet,
		Path:        "/api/v1/auth/status",
		Summary:     "Get bootstrap and current session authentication status",
		Tags:        []string{"Auth"},
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body AuthStatusResponse }, error) {
		needsSetup, err := s.deps.Auth.NeedsSetup(ctx)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		p, authed := auth.FromContext(ctx)
		resp := AuthStatusResponse{
			NeedsSetup:    needsSetup,
			Authenticated: authed,
		}
		if authed {
			resp.Principal = &p
		}
		return &struct{ Body AuthStatusResponse }{Body: resp}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID:   "setupAdmin",
		Method:        http.MethodPost,
		Path:          "/api/v1/auth/setup",
		Summary:       "Bootstrap the initial administrator account",
		Tags:          []string{"Auth"},
		DefaultStatus: http.StatusCreated,
	}, func(ctx context.Context, in *struct{ Body LoginRequest }) (*struct {
		SetCookie string `header:"Set-Cookie"`
		Body      AuthUserResponse
	}, error) {
		u, err := s.deps.Auth.BootstrapAdmin(ctx, in.Body.Username, in.Body.Password)
		if errors.Is(err, auth.ErrAlreadyInitialized) {
			return nil, huma.Error409Conflict(err.Error())
		}
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		out := &struct {
			SetCookie string `header:"Set-Cookie"`
			Body      AuthUserResponse
		}{
			Body: AuthUserResponse{User: u},
		}
		if rawTok, _, err := s.deps.Auth.Login(ctx, clientIPFromCtx(ctx), in.Body.Username, in.Body.Password); err == nil {
			c := s.deps.Auth.BuildSessionCookie(rawTok)
			out.SetCookie = c.String()
		}
		return out, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "login",
		Method:      http.MethodPost,
		Path:        "/api/v1/auth/login",
		Summary:     "Authenticate with username and password and set session cookie",
		Tags:        []string{"Auth"},
	}, func(ctx context.Context, in *struct{ Body LoginRequest }) (*struct {
		SetCookie string `header:"Set-Cookie"`
		Body      AuthUserResponse
	}, error) {
		rawTok, u, err := s.deps.Auth.Login(ctx, clientIPFromCtx(ctx), in.Body.Username, in.Body.Password)
		if errors.Is(err, auth.ErrRateLimited) {
			return nil, huma.Error429TooManyRequests(err.Error())
		}
		if err != nil {
			return nil, huma.Error401Unauthorized(err.Error())
		}
		c := s.deps.Auth.BuildSessionCookie(rawTok)
		return &struct {
			SetCookie string `header:"Set-Cookie"`
			Body      AuthUserResponse
		}{
			SetCookie: c.String(),
			Body:      AuthUserResponse{User: u},
		}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "logout",
		Method:      http.MethodPost,
		Path:        "/api/v1/auth/logout",
		Summary:     "Clear the active session cookie and revoke the server session",
		Tags:        []string{"Auth"},
	}, func(ctx context.Context, in *struct {
		SessionCookie string `cookie:"shepherd_session"`
	}) (*struct {
		SetCookie string `header:"Set-Cookie"`
		Body      OKResponse
	}, error) {
		if in.SessionCookie != "" {
			_ = s.deps.Auth.Logout(ctx, in.SessionCookie)
		}
		c := s.deps.Auth.BuildClearSessionCookie()
		return &struct {
			SetCookie string `header:"Set-Cookie"`
			Body      OKResponse
		}{
			SetCookie: c.String(),
			Body:      OKResponse{OK: true},
		}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "getAuthMe",
		Method:      http.MethodGet,
		Path:        "/api/v1/auth/me",
		Summary:     "Return the authenticated principal",
		Description: "Required scope: readonly.",
		Tags:        []string{"Auth"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body auth.Principal }, error) {
		p, _ := auth.FromContext(ctx)
		return &struct{ Body auth.Principal }{Body: p}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "listUsers",
		Method:      http.MethodGet,
		Path:        "/api/v1/auth/users",
		Summary:     "List local user accounts",
		Description: "Required scope: admin.",
		Tags:        []string{"Auth"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeAdmin),
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body []model.User }, error) {
		users, err := s.deps.Stores.Config.ListUsers(ctx)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		return &struct{ Body []model.User }{Body: nonNilSlice(users)}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID:   "createUser",
		Method:        http.MethodPost,
		Path:          "/api/v1/auth/users",
		Summary:       "Create a local user account",
		Description:   "Required scope: admin.",
		Tags:          []string{"Auth"},
		Security:      authSecurity,
		Middlewares:   s.requireScope(auth.ScopeAdmin),
		DefaultStatus: http.StatusCreated,
	}, func(ctx context.Context, in *struct{ Body CreateUserRequest }) (*struct{ Body *model.User }, error) {
		u, err := s.deps.Auth.CreateUser(ctx, in.Body.Username, in.Body.Password, in.Body.Role)
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		_ = s.deps.Stores.Config.AppendAudit(ctx, actorFromCtx(ctx), "user.create", u.Username, u.Role)
		return &struct{ Body *model.User }{Body: u}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "deleteUser",
		Method:      http.MethodDelete,
		Path:        "/api/v1/auth/users/{id}",
		Summary:     "Delete a local user account",
		Description: "Required scope: admin.",
		Tags:        []string{"Auth"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeAdmin),
	}, func(ctx context.Context, in *PathIDInput) (*struct{ Body DeletedResponse }, error) {
		if err := s.deps.Stores.Config.DeleteUserSafe(ctx, in.ID); err != nil {
			if errors.Is(err, store.ErrLastAdmin) {
				return nil, huma.Error409Conflict(err.Error())
			}
			return nil, mutationErr(err)
		}
		_ = s.deps.Stores.Config.AppendAudit(ctx, actorFromCtx(ctx), "user.delete", in.ID, "")
		return &struct{ Body DeletedResponse }{Body: DeletedResponse{Deleted: in.ID}}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "listTokens",
		Method:      http.MethodGet,
		Path:        "/api/v1/auth/tokens",
		Summary:     "List API bearer tokens",
		Description: "Required scope: admin.",
		Tags:        []string{"Auth"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeAdmin),
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body []model.APIToken }, error) {
		toks, err := s.deps.Stores.Config.ListAPITokens(ctx)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		return &struct{ Body []model.APIToken }{Body: nonNilSlice(toks)}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID:   "createToken",
		Method:        http.MethodPost,
		Path:          "/api/v1/auth/tokens",
		Summary:       "Create a scoped API bearer token",
		Description:   "Required scope: admin. Token scopes: admin, propose, readonly, metrics.",
		Tags:          []string{"Auth"},
		Security:      authSecurity,
		Middlewares:   s.requireScope(auth.ScopeAdmin),
		DefaultStatus: http.StatusCreated,
	}, func(ctx context.Context, in *struct{ Body CreateTokenRequest }) (*struct{ Body CreateTokenResponse }, error) {
		if in.Body.ExpiresInDays < 0 || in.Body.ExpiresInDays > 3650 {
			return nil, huma.Error400BadRequest("expires_in_days must be between 0 and 3650")
		}
		var exp *time.Time
		if in.Body.ExpiresInDays > 0 {
			t := time.Now().UTC().AddDate(0, 0, in.Body.ExpiresInDays)
			exp = &t
		}
		raw, tok, err := s.deps.Auth.CreateAPIToken(ctx, in.Body.Name, in.Body.Scope, actorFromCtx(ctx), exp)
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		_ = s.deps.Stores.Config.AppendAudit(ctx, actorFromCtx(ctx), "token.create", tok.Name, tok.Scope)
		return &struct{ Body CreateTokenResponse }{
			Body: CreateTokenResponse{Token: raw, Meta: tok},
		}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "deleteToken",
		Method:      http.MethodDelete,
		Path:        "/api/v1/auth/tokens/{id}",
		Summary:     "Revoke an API bearer token",
		Description: "Required scope: admin.",
		Tags:        []string{"Auth"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeAdmin),
	}, func(ctx context.Context, in *PathIDInput) (*struct{ Body DeletedResponse }, error) {
		if err := s.deps.Stores.Config.DeleteAPIToken(ctx, in.ID); err != nil {
			return nil, mutationErr(err)
		}
		_ = s.deps.Stores.Config.AppendAudit(ctx, actorFromCtx(ctx), "token.delete", in.ID, "")
		return &struct{ Body DeletedResponse }{Body: DeletedResponse{Deleted: in.ID}}, nil
	})
}
