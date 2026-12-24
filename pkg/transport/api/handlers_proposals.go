package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"github.com/elee1766/shepherd/pkg/control/auth"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/control/reconcile"
	"github.com/elee1766/shepherd/pkg/control/registry"
	"github.com/elee1766/shepherd/pkg/storage/store"
)

type SubmitProposalRequest struct {
	ID         string          `json:"id,omitempty" doc:"Optional proposal ID; generated if omitted"`
	Kind       string          `json:"kind" doc:"Mutation kind (upsert_device, delete_device, upsert_dns_record, delete_dns_record, add_user_rule, remove_user_rule, upsert_group, delete_group, upsert_network, delete_network, upsert_infra_node, delete_infra_node, upsert_device_link, delete_device_link)"`
	TargetKey  string          `json:"target_key,omitempty" doc:"Optional target entity key for cross-proposal conflict detection"`
	Payload    json.RawMessage `json:"payload" doc:"JSON payload matching the proposal kind"`
	Summary    string          `json:"summary,omitempty" doc:"Short human-readable summary of the suggested edit"`
	Rationale  string          `json:"rationale,omitempty" doc:"Explanation or evidence supporting the suggestion"`
	Confidence float64         `json:"confidence,omitempty" doc:"Agent confidence score between 0.0 and 1.0"`
	FlagID     string          `json:"flag_id,omitempty" doc:"Optional data quality flag ID addressed by this proposal"`
}

type ReviewNoteRequest struct {
	Note string `json:"note,omitempty" doc:"Optional reviewer note"`
}

type CreateFlagRequest struct {
	ID         string `json:"id,omitempty" doc:"Optional flag ID; generated if omitted"`
	TargetKind string `json:"target_kind" doc:"Entity kind (device, network, dns_record, group, infra_node, device_link, dns_config)"`
	TargetID   string `json:"target_id" doc:"Identifier of the flagged entity"`
	Field      string `json:"field,omitempty" doc:"Optional specific field name"`
	Reason     string `json:"reason,omitempty" doc:"Flag reason (outdated, possibly_incorrect, stale, duplicate, missing_metadata)"`
	Note       string `json:"note,omitempty" doc:"Explanation of what appears outdated or incorrect"`
}

type ResolveFlagRequest struct {
	Status string `json:"status,omitempty" doc:"Target status: resolved, dismissed, open, or in_review (default resolved)"`
	Note   string `json:"note,omitempty" doc:"Optional resolution note"`
}

func (s *Server) registerProposalRoutes() {
	// --- Proposals ---

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "listProposals",
		Method:      http.MethodGet,
		Path:        "/api/v1/proposals",
		Summary:     "List pending, validated, conflicted, and resolved agent proposals",
		Description: "Required scope: readonly.",
		Tags:        []string{"Proposals"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, in *struct {
		Status string `query:"status" doc:"Filter by status (active, pending, validated, invalid, conflicted, applied, rejected, superseded)"`
		Kind   string `query:"kind" doc:"Filter by proposal kind"`
		Limit  int    `query:"limit" doc:"Maximum proposals to return"`
	}) (*struct{ Body []model.Proposal }, error) {
		list, err := s.deps.Stores.Config.ListProposals(ctx, strings.TrimSpace(in.Status), strings.TrimSpace(in.Kind), in.Limit)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		for i := range list {
			list[i] = redactProposalForContext(ctx, list[i])
		}
		return &struct{ Body []model.Proposal }{Body: nonNilSlice(list)}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "getProposal",
		Method:      http.MethodGet,
		Path:        "/api/v1/proposals/{id}",
		Summary:     "Get a single proposal by ID",
		Description: "Required scope: readonly.",
		Tags:        []string{"Proposals"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, in *PathIDInput) (*struct{ Body *model.Proposal }, error) {
		p, err := s.deps.Stores.Config.GetProposal(ctx, in.ID)
		if errors.Is(err, store.ErrNotFound) {
			return nil, huma.Error404NotFound("proposal not found")
		}
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		if p != nil {
			red := redactProposalForContext(ctx, *p)
			p = &red
		}
		return &struct{ Body *model.Proposal }{Body: p}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID:      "submitProposal",
		Method:           http.MethodPost,
		Path:             "/api/v1/proposals",
		Summary:          "Submit a non-confirmed suggested edit or addition for reconciliation",
		Description:      "Required scope: propose (or admin).",
		Tags:             []string{"Proposals"},
		Security:         authSecurity,
		Middlewares:      s.requireScope(auth.ScopePropose),
		DefaultStatus:    http.StatusCreated,
		SkipValidateBody: true,
	}, func(ctx context.Context, in *struct{ Body SubmitProposalRequest }) (*struct{ Body *model.Proposal }, error) {
		if s.deps.Reconcile == nil {
			return nil, huma.Error503ServiceUnavailable("reconciliation engine not active")
		}
		if strings.TrimSpace(in.Body.Kind) == "" {
			return nil, huma.Error400BadRequest("kind is required")
		}
		p := model.Proposal{
			ID:         in.Body.ID,
			Kind:       in.Body.Kind,
			TargetKey:  in.Body.TargetKey,
			Payload:    in.Body.Payload,
			Summary:    in.Body.Summary,
			Rationale:  in.Body.Rationale,
			Confidence: in.Body.Confidence,
			FlagID:     in.Body.FlagID,
		}
		created, err := s.deps.Reconcile.SubmitProposal(ctx, p, actorFromCtx(ctx))
		if err != nil {
			return nil, reconcileErr(err)
		}
		return &struct{ Body *model.Proposal }{Body: created}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "approveProposal",
		Method:      http.MethodPost,
		Path:        "/api/v1/proposals/{id}/approve",
		Summary:     "Approve and atomically apply a proposal to live desired state",
		Description: "Required scope: admin.",
		Tags:        []string{"Proposals"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeAdmin),
	}, func(ctx context.Context, in *struct {
		ID   string `path:"id"`
		Body *ReviewNoteRequest
	}) (*struct{ Body *model.Proposal }, error) {
		if s.deps.Reconcile == nil {
			return nil, huma.Error503ServiceUnavailable("reconciliation engine not active")
		}
		note := ""
		if in.Body != nil {
			note = in.Body.Note
		}
		updated, err := s.deps.Reconcile.ApproveProposal(ctx, in.ID, actorFromCtx(ctx), note)
		if err != nil {
			return nil, reconcileErr(err)
		}
		return &struct{ Body *model.Proposal }{Body: updated}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "rejectProposal",
		Method:      http.MethodPost,
		Path:        "/api/v1/proposals/{id}/reject",
		Summary:     "Reject a pending or conflicted proposal",
		Description: "Required scope: admin.",
		Tags:        []string{"Proposals"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeAdmin),
	}, func(ctx context.Context, in *struct {
		ID   string `path:"id"`
		Body *ReviewNoteRequest
	}) (*struct{ Body *model.Proposal }, error) {
		if s.deps.Reconcile == nil {
			return nil, huma.Error503ServiceUnavailable("reconciliation engine not active")
		}
		note := ""
		if in.Body != nil {
			note = in.Body.Note
		}
		updated, err := s.deps.Reconcile.RejectProposal(ctx, in.ID, actorFromCtx(ctx), note)
		if err != nil {
			return nil, reconcileErr(err)
		}
		return &struct{ Body *model.Proposal }{Body: updated}, nil
	})

	// --- Reconciliation Trigger & Policy Config ---

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "runReconcile",
		Method:      http.MethodPost,
		Path:        "/api/v1/reconcile/run",
		Summary:     "Trigger an immediate background reconciliation pass over active proposals",
		Description: "Required scope: admin.",
		Tags:        []string{"Proposals"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeAdmin),
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body reconcile.ReconcileSummary }, error) {
		if s.deps.Reconcile == nil {
			return nil, huma.Error503ServiceUnavailable("reconciliation engine not active")
		}
		res, err := s.deps.Reconcile.ReconcileOnce(ctx)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		return &struct{ Body reconcile.ReconcileSummary }{Body: res}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "getReconcileConfig",
		Method:      http.MethodGet,
		Path:        "/api/v1/reconcile/config",
		Summary:     "Get background reconciliation and auto-apply policy configuration",
		Description: "Required scope: readonly.",
		Tags:        []string{"Proposals"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body model.ReconcileConfig }, error) {
		st, _ := s.deps.Registry.State()
		return &struct{ Body model.ReconcileConfig }{Body: st.Reconcile}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID:      "updateReconcileConfig",
		Method:           http.MethodPut,
		Path:             "/api/v1/reconcile/config",
		Summary:          "Update background reconciliation and auto-apply policy configuration",
		Description:      "Required scope: admin.",
		Tags:             []string{"Proposals"},
		Security:         authSecurity,
		Middlewares:      s.requireScope(auth.ScopeAdmin),
		SkipValidateBody: true,
	}, func(ctx context.Context, in *struct{ Body model.ReconcileConfig }) (*struct{ Body model.ReconcileConfig }, error) {
		_, err := s.deps.Registry.Mutate(ctx, actorFromCtx(ctx), "update reconcile config", func(st *model.DesiredState) error {
			st.Reconcile = in.Body
			return nil
		})
		if err != nil {
			return nil, mutationErr(err)
		}
		st, _ := s.deps.Registry.State()
		return &struct{ Body model.ReconcileConfig }{Body: st.Reconcile}, nil
	})

	// --- Data Quality Flags ---

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "listFlags",
		Method:      http.MethodGet,
		Path:        "/api/v1/flags",
		Summary:     "List data quality flags marking potentially outdated or incorrect registry records",
		Description: "Required scope: readonly.",
		Tags:        []string{"Flags"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, in *struct {
		Status     string `query:"status" doc:"Filter by status (active, open, in_review, resolved, dismissed)"`
		TargetKind string `query:"target_kind" doc:"Filter by target entity kind"`
		TargetID   string `query:"target_id" doc:"Filter by target entity ID"`
		Limit      int    `query:"limit" doc:"Maximum flags to return"`
	}) (*struct{ Body []model.DataFlag }, error) {
		list, err := s.deps.Stores.Config.ListDataFlags(
			ctx,
			strings.TrimSpace(in.Status),
			strings.TrimSpace(in.TargetKind),
			strings.TrimSpace(in.TargetID),
			in.Limit,
		)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		return &struct{ Body []model.DataFlag }{Body: nonNilSlice(list)}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID:      "createFlag",
		Method:           http.MethodPost,
		Path:             "/api/v1/flags",
		Summary:          "Flag an existing registry record as outdated or possibly incorrect",
		Description:      "Required scope: propose (or admin).",
		Tags:             []string{"Flags"},
		Security:         authSecurity,
		Middlewares:      s.requireScope(auth.ScopePropose),
		DefaultStatus:    http.StatusCreated,
		SkipValidateBody: true,
	}, func(ctx context.Context, in *struct{ Body CreateFlagRequest }) (*struct{ Body *model.DataFlag }, error) {
		if s.deps.Reconcile == nil {
			return nil, huma.Error503ServiceUnavailable("reconciliation engine not active")
		}
		if strings.TrimSpace(in.Body.TargetKind) == "" {
			return nil, huma.Error400BadRequest("target_kind is required")
		}
		if strings.TrimSpace(in.Body.TargetID) == "" {
			return nil, huma.Error400BadRequest("target_id is required")
		}
		f := model.DataFlag{
			ID:         in.Body.ID,
			TargetKind: in.Body.TargetKind,
			TargetID:   in.Body.TargetID,
			Field:      in.Body.Field,
			Reason:     in.Body.Reason,
			Note:       in.Body.Note,
		}
		created, err := s.deps.Reconcile.FlagData(ctx, f, actorFromCtx(ctx))
		if err != nil {
			return nil, reconcileErr(err)
		}
		return &struct{ Body *model.DataFlag }{Body: created}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "resolveFlag",
		Method:      http.MethodPost,
		Path:        "/api/v1/flags/{id}/resolve",
		Summary:     "Update the resolution status of a data quality flag",
		Description: "Required scope: admin.",
		Tags:        []string{"Flags"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeAdmin),
	}, func(ctx context.Context, in *struct {
		ID   string `path:"id"`
		Body *ResolveFlagRequest
	}) (*struct{ Body *model.DataFlag }, error) {
		if s.deps.Reconcile == nil {
			return nil, huma.Error503ServiceUnavailable("reconciliation engine not active")
		}
		status := ""
		note := ""
		if in.Body != nil {
			status = strings.TrimSpace(in.Body.Status)
			note = in.Body.Note
		}
		if status == "" {
			status = model.FlagStatusResolved
		}
		switch status {
		case model.FlagStatusResolved, model.FlagStatusDismissed, model.FlagStatusOpen, model.FlagStatusInReview:
		default:
			return nil, huma.Error400BadRequest("status must be resolved, dismissed, open, or in_review")
		}
		updated, err := s.deps.Reconcile.ResolveFlag(ctx, in.ID, status, actorFromCtx(ctx), note)
		if err != nil {
			return nil, reconcileErr(err)
		}
		return &struct{ Body *model.DataFlag }{Body: updated}, nil
	})
}

func reconcileErr(err error) error {
	var valErrs registry.ValidationErrors
	if errors.As(err, &valErrs) {
		details := make([]error, 0, len(valErrs))
		for _, ve := range valErrs {
			details = append(details, &huma.ErrorDetail{
				Location: ve.Path,
				Message:  ve.Message,
			})
		}
		return huma.Error422UnprocessableEntity("validation failed", details...)
	}
	if errors.Is(err, store.ErrNotFound) {
		return huma.Error404NotFound(err.Error())
	}
	return huma.Error400BadRequest(err.Error())
}
