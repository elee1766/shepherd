package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/elee1766/shepherd/pkg/auth"
)

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	_, revID := s.deps.Registry.State()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "ok",
		"version":     s.deps.Version,
		"revision_id": revID,
		"time":        time.Now().UTC(),
	})
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	needsSetup, err := s.deps.Auth.NeedsSetup(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	p, authed := s.deps.Auth.Authenticate(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"needs_setup":   needsSetup,
		"authenticated": authed,
		"principal":     p,
	})
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := s.deps.Auth.BootstrapAdmin(r.Context(), req.Username, req.Password)
	if errors.Is(err, auth.ErrAlreadyInitialized) {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	rawTok, _, err := s.deps.Auth.Login(r.Context(), clientIP(r), req.Username, req.Password)
	if err == nil {
		s.deps.Auth.SetSessionCookie(w, rawTok)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"user": u})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	rawTok, u, err := s.deps.Auth.Login(r.Context(), clientIP(r), req.Username, req.Password)
	if errors.Is(err, auth.ErrRateLimited) {
		writeErr(w, http.StatusTooManyRequests, err.Error())
		return
	}
	if err != nil {
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	s.deps.Auth.SetSessionCookie(w, rawTok)
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(auth.SessionCookieName); err == nil {
		_ = s.deps.Auth.Logout(r.Context(), c.Value)
	}
	s.deps.Auth.ClearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.deps.Stores.Config.ListUsers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, users)
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := s.deps.Auth.CreateUser(r.Context(), req.Username, req.Password, req.Role)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.deps.Stores.Config.AppendAudit(r.Context(), s.actor(r), "user.create", u.Username, u.Role)
	writeJSON(w, http.StatusCreated, u)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.deps.Stores.Config.DeleteUser(r.Context(), id); err != nil {
		writeMutationErr(w, err)
		return
	}
	_ = s.deps.Stores.Config.AppendAudit(r.Context(), s.actor(r), "user.delete", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	toks, err := s.deps.Stores.Config.ListAPITokens(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, toks)
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name          string `json:"name"`
		Scope         string `json:"scope"`
		ExpiresInDays int    `json:"expires_in_days"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var exp *time.Time
	if req.ExpiresInDays > 0 {
		t := time.Now().UTC().Add(time.Duration(req.ExpiresInDays) * 24 * time.Hour)
		exp = &t
	}
	raw, tok, err := s.deps.Auth.CreateAPIToken(r.Context(), req.Name, req.Scope, s.actor(r), exp)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.deps.Stores.Config.AppendAudit(r.Context(), s.actor(r), "token.create", tok.Name, tok.Scope)
	writeJSON(w, http.StatusCreated, map[string]any{"token": raw, "meta": tok})
}

func (s *Server) handleDeleteToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.deps.Stores.Config.DeleteAPIToken(r.Context(), id); err != nil {
		writeMutationErr(w, err)
		return
	}
	_ = s.deps.Stores.Config.AppendAudit(r.Context(), s.actor(r), "token.delete", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}
