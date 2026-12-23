package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/registry"
	"github.com/elee1766/shepherd/pkg/store"
)

func (s *Server) handleGetState(w http.ResponseWriter, r *http.Request) {
	st, revID := s.deps.Registry.State()
	w.Header().Set("X-Shepherd-Revision", strconv.FormatInt(revID, 10))
	if wantsYAML(r) {
		b, err := yaml.Marshal(st)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/yaml")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revision_id": revID, "state": st})
}

func (s *Server) handlePlanState(w http.ResponseWriter, r *http.Request) {
	candidate, err := decodeStateBody(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_, diff, valErrs := s.deps.Registry.Plan(candidate)
	if len(valErrs) > 0 {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"valid": false, "errors": valErrs})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"valid": true, "diff": diff})
}

func (s *Server) handleApplyState(w http.ResponseWriter, r *http.Request) {
	candidate, err := decodeStateBody(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	summary := r.URL.Query().Get("summary")
	rev, diff, changed, err := s.deps.Registry.Apply(r.Context(), candidate, s.actor(r), summary)
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	_, curRev := s.deps.Registry.State()
	resp := map[string]any{"changed": changed, "diff": diff, "revision_id": curRev}
	if rev != nil {
		resp["revision"] = rev
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleListRevisions(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	revs, err := s.deps.Stores.Config.ListRevisions(r.Context(), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, revs)
}

func (s *Server) handleGetRevision(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid revision id")
		return
	}
	rev, st, err := s.deps.Stores.Config.GetRevision(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "revision not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revision": rev, "state": st})
}

func (s *Server) handleDiffRevision(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid revision id")
		return
	}
	targetRev, targetState, err := s.deps.Stores.Config.GetRevision(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "revision not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	var fromRevID int64
	var fromState *model.DesiredState
	against := strings.TrimSpace(r.URL.Query().Get("against"))
	switch {
	case against == "":
		fromState, fromRevID = s.deps.Registry.State()
	case strings.EqualFold(against, "prev"):
		prevRev, prevState, prevErr := s.deps.Stores.Config.GetPreviousRevision(r.Context(), id)
		if errors.Is(prevErr, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "previous revision not found")
			return
		}
		if prevErr != nil {
			writeErr(w, http.StatusInternalServerError, prevErr.Error())
			return
		}
		fromRevID = prevRev.ID
		fromState = prevState
	default:
		otherID, parseErr := strconv.ParseInt(against, 10, 64)
		if parseErr != nil {
			writeErr(w, http.StatusBadRequest, "invalid against revision id")
			return
		}
		otherRev, otherState, getErr := s.deps.Stores.Config.GetRevision(r.Context(), otherID)
		if errors.Is(getErr, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "comparison revision not found")
			return
		}
		if getErr != nil {
			writeErr(w, http.StatusInternalServerError, getErr.Error())
			return
		}
		fromRevID = otherRev.ID
		fromState = otherState
	}

	diff := registry.Diff(fromState, targetState)
	fromYAML, err := yaml.Marshal(fromState)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	toYAML, err := yaml.Marshal(targetState)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"from_revision": fromRevID,
		"to_revision":   targetRev.ID,
		"diff":          diff,
		"from_yaml":     string(fromYAML),
		"to_yaml":       string(toYAML),
	})
}

func (s *Server) handleRollbackRevision(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid revision id")
		return
	}
	rev, diff, err := s.deps.Registry.Rollback(r.Context(), id, s.actor(r))
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "revision not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revision": rev, "diff": diff})
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	entries, err := s.deps.Stores.Config.ListAudit(r.Context(), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, entries)
}
