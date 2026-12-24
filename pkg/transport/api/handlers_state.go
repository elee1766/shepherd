package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/danielgtaylor/huma/v2"
	"github.com/goccy/go-yaml"

	"github.com/elee1766/shepherd/pkg/control/auth"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/control/registry"
	"github.com/elee1766/shepherd/pkg/storage/store"
)

type StateResponse struct {
	RevisionID int64               `json:"revision_id"`
	State      *model.DesiredState `json:"state"`
}

type PlanStateResponse struct {
	Valid  bool                      `json:"valid"`
	Diff   *registry.StateDiff       `json:"diff,omitempty"`
	Errors registry.ValidationErrors `json:"errors,omitempty"`
}

type ApplyStateResponse struct {
	Changed    bool                  `json:"changed"`
	Diff       registry.StateDiff    `json:"diff"`
	RevisionID int64                 `json:"revision_id"`
	Revision   *model.ConfigRevision `json:"revision,omitempty"`
}

type RevisionDetailResponse struct {
	Revision *model.ConfigRevision `json:"revision"`
	State    *model.DesiredState   `json:"state"`
}

type RevisionDiffResponse struct {
	FromRevision int64              `json:"from_revision"`
	ToRevision   int64              `json:"to_revision"`
	Diff         registry.StateDiff `json:"diff"`
	FromYAML     string             `json:"from_yaml"`
	ToYAML       string             `json:"to_yaml"`
}

type RollbackResponse struct {
	Revision *model.ConfigRevision `json:"revision"`
	Diff     registry.StateDiff    `json:"diff"`
}

func (s *Server) registerStateRoutes() {
	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "getState",
		Method:      http.MethodGet,
		Path:        "/api/v1/state",
		Summary:     "Export the current declarative desired state",
		Description: "Required scope: readonly. Pass ?format=yaml or Accept: application/yaml for raw YAML output.",
		Tags:        []string{"State"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, _ *struct {
		Format string `query:"format" doc:"Optional output format: json or yaml"`
	}) (*struct {
		RevisionHeader string `header:"X-Shepherd-Revision"`
		Body           StateResponse
	}, error) {
		st, revID := s.deps.Registry.State()
		st = redactStateForContext(ctx, st)
		return &struct {
			RevisionHeader string `header:"X-Shepherd-Revision"`
			Body           StateResponse
		}{
			RevisionHeader: strconv.FormatInt(revID, 10),
			Body:           StateResponse{RevisionID: revID, State: st},
		}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID:      "planState",
		Method:           http.MethodPost,
		Path:             "/api/v1/state/plan",
		Summary:          "Validate a candidate desired state and compute its diff without applying",
		Description:      "Required scope: admin. Also accepts application/yaml or ?format=yaml.",
		Tags:             []string{"State"},
		Security:         authSecurity,
		Middlewares:      s.requireScope(auth.ScopeAdmin),
		SkipValidateBody: true,
		MaxBodyBytes:     8 << 20,
	}, func(ctx context.Context, in *struct {
		Format string             `query:"format" doc:"Optional input format: json or yaml"`
		Body   model.DesiredState
	}) (*struct {
		Status int
		Body   PlanStateResponse
	}, error) {
		_, diff, valErrs := s.deps.Registry.Plan(&in.Body)
		if len(valErrs) > 0 {
			return &struct {
				Status int
				Body   PlanStateResponse
			}{
				Status: http.StatusUnprocessableEntity,
				Body:   PlanStateResponse{Valid: false, Errors: valErrs},
			}, nil
		}
		return &struct {
			Status int
			Body   PlanStateResponse
		}{
			Status: http.StatusOK,
			Body:   PlanStateResponse{Valid: true, Diff: &diff},
		}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID:      "applyState",
		Method:           http.MethodPut,
		Path:             "/api/v1/state",
		Summary:          "Atomically validate and apply a full declarative desired state",
		Description:      "Required scope: admin. Also accepts application/yaml or ?format=yaml.",
		Tags:             []string{"State"},
		Security:         authSecurity,
		Middlewares:      s.requireScope(auth.ScopeAdmin),
		SkipValidateBody: true,
		MaxBodyBytes:     8 << 20,
	}, func(ctx context.Context, in *struct {
		Summary string             `query:"summary" doc:"Optional revision summary"`
		Format  string             `query:"format" doc:"Optional input format: json or yaml"`
		Body    model.DesiredState
	}) (*struct{ Body ApplyStateResponse }, error) {
		rev, diff, changed, err := s.deps.Registry.Apply(ctx, &in.Body, actorFromCtx(ctx), in.Summary)
		if err != nil {
			return nil, mutationErr(err)
		}
		_, curRev := s.deps.Registry.State()
		return &struct{ Body ApplyStateResponse }{
			Body: ApplyStateResponse{
				Changed:    changed,
				Diff:       diff,
				RevisionID: curRev,
				Revision:   rev,
			},
		}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "listRevisions",
		Method:      http.MethodGet,
		Path:        "/api/v1/revisions",
		Summary:     "List configuration revision history",
		Description: "Required scope: readonly.",
		Tags:        []string{"State"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, in *struct {
		Limit int `query:"limit" doc:"Maximum revisions to return"`
	}) (*struct{ Body []model.ConfigRevision }, error) {
		revs, err := s.deps.Stores.Config.ListRevisions(ctx, in.Limit)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		return &struct{ Body []model.ConfigRevision }{Body: nonNilSlice(revs)}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "getRevision",
		Method:      http.MethodGet,
		Path:        "/api/v1/revisions/{id}",
		Summary:     "Get a specific configuration revision snapshot",
		Description: "Required scope: readonly.",
		Tags:        []string{"State"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, in *struct {
		ID int64 `path:"id"`
	}) (*struct{ Body RevisionDetailResponse }, error) {
		rev, st, err := s.deps.Stores.Config.GetRevision(ctx, in.ID)
		if errors.Is(err, store.ErrNotFound) {
			return nil, huma.Error404NotFound("revision not found")
		}
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		if p, ok := auth.FromContext(ctx); !ok || !p.HasScope(auth.ScopeAdmin) {
			if rev != nil {
				cp := *rev
				cp.StateJSON = ""
				rev = &cp
			}
		}
		return &struct{ Body RevisionDetailResponse }{
			Body: RevisionDetailResponse{Revision: rev, State: redactStateForContext(ctx, st)},
		}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "diffRevision",
		Method:      http.MethodGet,
		Path:        "/api/v1/revisions/{id}/diff",
		Summary:     "Diff a revision against current state, previous revision, or another revision ID",
		Description: "Required scope: readonly.",
		Tags:        []string{"State"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, in *struct {
		ID      int64  `path:"id"`
		Against string `query:"against" doc:"Baseline to diff against: empty (current state), 'prev', or a revision ID"`
	}) (*struct{ Body RevisionDiffResponse }, error) {
		targetRev, targetState, err := s.deps.Stores.Config.GetRevision(ctx, in.ID)
		if errors.Is(err, store.ErrNotFound) {
			return nil, huma.Error404NotFound("revision not found")
		}
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}

		var fromRevID int64
		var fromState *model.DesiredState
		against := strings.TrimSpace(in.Against)
		switch {
		case against == "":
			fromState, fromRevID = s.deps.Registry.State()
		case strings.EqualFold(against, "prev"):
			prevRev, prevState, prevErr := s.deps.Stores.Config.GetPreviousRevision(ctx, in.ID)
			if errors.Is(prevErr, store.ErrNotFound) {
				return nil, huma.Error404NotFound("previous revision not found")
			}
			if prevErr != nil {
				return nil, huma.Error500InternalServerError(prevErr.Error())
			}
			fromRevID = prevRev.ID
			fromState = prevState
		default:
			otherID, parseErr := strconv.ParseInt(against, 10, 64)
			if parseErr != nil {
				return nil, huma.Error400BadRequest("invalid against revision id")
			}
			otherRev, otherState, getErr := s.deps.Stores.Config.GetRevision(ctx, otherID)
			if errors.Is(getErr, store.ErrNotFound) {
				return nil, huma.Error404NotFound("comparison revision not found")
			}
			if getErr != nil {
				return nil, huma.Error500InternalServerError(getErr.Error())
			}
			fromRevID = otherRev.ID
			fromState = otherState
		}

		fromState = redactStateForContext(ctx, fromState)
		targetState = redactStateForContext(ctx, targetState)
		diff := registry.Diff(fromState, targetState)
		fromYAML, err := yaml.Marshal(fromState)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		toYAML, err := yaml.Marshal(targetState)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}

		return &struct{ Body RevisionDiffResponse }{
			Body: RevisionDiffResponse{
				FromRevision: fromRevID,
				ToRevision:   targetRev.ID,
				Diff:         diff,
				FromYAML:     string(fromYAML),
				ToYAML:       string(toYAML),
			},
		}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "rollbackRevision",
		Method:      http.MethodPost,
		Path:        "/api/v1/revisions/{id}/rollback",
		Summary:     "Roll back desired state to a historical revision",
		Description: "Required scope: admin.",
		Tags:        []string{"State"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeAdmin),
	}, func(ctx context.Context, in *struct {
		ID int64 `path:"id"`
	}) (*struct{ Body RollbackResponse }, error) {
		rev, diff, err := s.deps.Registry.Rollback(ctx, in.ID, actorFromCtx(ctx))
		if errors.Is(err, store.ErrNotFound) {
			return nil, huma.Error404NotFound("revision not found")
		}
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		return &struct{ Body RollbackResponse }{
			Body: RollbackResponse{Revision: rev, Diff: diff},
		}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "listAudit",
		Method:      http.MethodGet,
		Path:        "/api/v1/audit",
		Summary:     "List administrative audit log entries",
		Description: "Required scope: readonly.",
		Tags:        []string{"State"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, in *struct {
		Limit int `query:"limit" doc:"Maximum audit entries to return"`
	}) (*struct{ Body []model.AuditEntry }, error) {
		entries, err := s.deps.Stores.Config.ListAudit(ctx, in.Limit)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		return &struct{ Body []model.AuditEntry }{Body: nonNilSlice(entries)}, nil
	})
}
