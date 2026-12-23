package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/registry"
	"github.com/elee1766/shepherd/pkg/store"
)

// --- Proposals ---

func (s *Server) handleListProposals(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	status := strings.TrimSpace(q.Get("status"))
	kind := strings.TrimSpace(q.Get("kind"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	list, err := s.deps.Stores.Config.ListProposals(r.Context(), status, kind, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleGetProposal(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, err := s.deps.Stores.Config.GetProposal(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "proposal not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleSubmitProposal(w http.ResponseWriter, r *http.Request) {
	if s.deps.Reconcile == nil {
		writeErr(w, http.StatusServiceUnavailable, "reconciliation engine not active")
		return
	}
	var p model.Proposal
	if err := decodeJSON(r, &p); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(p.Kind) == "" {
		writeErr(w, http.StatusBadRequest, "kind is required")
		return
	}
	created, err := s.deps.Reconcile.SubmitProposal(r.Context(), p, s.actor(r))
	if err != nil {
		writeReconcileErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleApproveProposal(w http.ResponseWriter, r *http.Request) {
	if s.deps.Reconcile == nil {
		writeErr(w, http.StatusServiceUnavailable, "reconciliation engine not active")
		return
	}
	var req struct {
		Note string `json:"note"`
	}
	if err := decodeOptionalJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	updated, err := s.deps.Reconcile.ApproveProposal(r.Context(), r.PathValue("id"), s.actor(r), req.Note)
	if err != nil {
		writeReconcileErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleRejectProposal(w http.ResponseWriter, r *http.Request) {
	if s.deps.Reconcile == nil {
		writeErr(w, http.StatusServiceUnavailable, "reconciliation engine not active")
		return
	}
	var req struct {
		Note string `json:"note"`
	}
	if err := decodeOptionalJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	updated, err := s.deps.Reconcile.RejectProposal(r.Context(), r.PathValue("id"), s.actor(r), req.Note)
	if err != nil {
		writeReconcileErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

// --- Reconciliation Trigger & Policy Config ---

func (s *Server) handleRunReconcile(w http.ResponseWriter, r *http.Request) {
	if s.deps.Reconcile == nil {
		writeErr(w, http.StatusServiceUnavailable, "reconciliation engine not active")
		return
	}
	res, err := s.deps.Reconcile.ReconcileOnce(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleGetReconcileConfig(w http.ResponseWriter, r *http.Request) {
	st, _ := s.deps.Registry.State()
	writeJSON(w, http.StatusOK, st.Reconcile)
}

func (s *Server) handleUpdateReconcileConfig(w http.ResponseWriter, r *http.Request) {
	var cfg model.ReconcileConfig
	if err := decodeJSON(r, &cfg); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_, err := s.deps.Registry.Mutate(r.Context(), s.actor(r), "update reconcile config", func(st *model.DesiredState) error {
		st.Reconcile = cfg
		return nil
	})
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	st, _ := s.deps.Registry.State()
	writeJSON(w, http.StatusOK, st.Reconcile)
}

// --- Data Quality Flags ---

func (s *Server) handleListFlags(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	status := strings.TrimSpace(q.Get("status"))
	targetKind := strings.TrimSpace(q.Get("target_kind"))
	targetID := strings.TrimSpace(q.Get("target_id"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	list, err := s.deps.Stores.Config.ListDataFlags(r.Context(), status, targetKind, targetID, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleCreateFlag(w http.ResponseWriter, r *http.Request) {
	if s.deps.Reconcile == nil {
		writeErr(w, http.StatusServiceUnavailable, "reconciliation engine not active")
		return
	}
	var f model.DataFlag
	if err := decodeJSON(r, &f); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(f.TargetKind) == "" {
		writeErr(w, http.StatusBadRequest, "target_kind is required")
		return
	}
	if strings.TrimSpace(f.TargetID) == "" {
		writeErr(w, http.StatusBadRequest, "target_id is required")
		return
	}
	created, err := s.deps.Reconcile.FlagData(r.Context(), f, s.actor(r))
	if err != nil {
		writeReconcileErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleResolveFlag(w http.ResponseWriter, r *http.Request) {
	if s.deps.Reconcile == nil {
		writeErr(w, http.StatusServiceUnavailable, "reconciliation engine not active")
		return
	}
	var req struct {
		Status string `json:"status"`
		Note   string `json:"note"`
	}
	if err := decodeOptionalJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	status := strings.TrimSpace(req.Status)
	if status == "" {
		status = model.FlagStatusResolved
	}
	switch status {
	case model.FlagStatusResolved, model.FlagStatusDismissed, model.FlagStatusOpen, model.FlagStatusInReview:
	default:
		writeErr(w, http.StatusBadRequest, "status must be resolved, dismissed, open, or in_review")
		return
	}
	updated, err := s.deps.Reconcile.ResolveFlag(r.Context(), r.PathValue("id"), status, s.actor(r), req.Note)
	if err != nil {
		writeReconcileErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func decodeOptionalJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 4<<20))
	if err := dec.Decode(dst); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func writeReconcileErr(w http.ResponseWriter, err error) {
	var valErrs registry.ValidationErrors
	if errors.As(err, &valErrs) {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "validation failed", "errors": valErrs})
		return
	}
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeErr(w, http.StatusBadRequest, err.Error())
}
