package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/nullism/bqb"

	"github.com/elee1766/shepherd/pkg/model"
)

// --- Proposals ---

func (s *ConfigStore) CreateProposal(ctx context.Context, p model.Proposal) error {
	valJSON, _ := json.Marshal(nonNilStrings(p.ValidationErrors))
	confJSON, _ := json.Marshal(nonNilStrings(p.ConflictsWith))
	var recAt, resAt any
	if p.ReconciledAt != nil {
		recAt = p.ReconciledAt.UTC().Format(time.RFC3339Nano)
	}
	if p.ResolvedAt != nil {
		resAt = p.ResolvedAt.UTC().Format(time.RFC3339Nano)
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO proposals (
			id, kind, target_key, payload_json, summary, rationale, confidence,
			proposed_by, flag_id, status, validation_errors_json, conflicts_with_json,
			diff_summary, applied_revision_id, reviewed_by, review_note,
			created_at, updated_at, reconciled_at, resolved_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		p.ID, p.Kind, p.TargetKey, string(p.Payload), p.Summary, p.Rationale, p.Confidence,
		p.ProposedBy, p.FlagID, p.Status, string(valJSON), string(confJSON),
		p.DiffSummary, p.AppliedRevisionID, p.ReviewedBy, p.ReviewNote,
		p.CreatedAt.UTC().Format(time.RFC3339Nano), p.UpdatedAt.UTC().Format(time.RFC3339Nano), recAt, resAt,
	)
	return err
}

func (s *ConfigStore) UpdateProposal(ctx context.Context, p model.Proposal) error {
	valJSON, _ := json.Marshal(nonNilStrings(p.ValidationErrors))
	confJSON, _ := json.Marshal(nonNilStrings(p.ConflictsWith))
	var recAt, resAt any
	if p.ReconciledAt != nil {
		recAt = p.ReconciledAt.UTC().Format(time.RFC3339Nano)
	}
	if p.ResolvedAt != nil {
		resAt = p.ResolvedAt.UTC().Format(time.RFC3339Nano)
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE proposals SET
			target_key = ?, payload_json = ?, summary = ?, rationale = ?, confidence = ?,
			flag_id = ?, status = ?, validation_errors_json = ?, conflicts_with_json = ?,
			diff_summary = ?, applied_revision_id = ?, reviewed_by = ?, review_note = ?,
			updated_at = ?, reconciled_at = ?, resolved_at = ?
		WHERE id = ?
	`,
		p.TargetKey, string(p.Payload), p.Summary, p.Rationale, p.Confidence,
		p.FlagID, p.Status, string(valJSON), string(confJSON),
		p.DiffSummary, p.AppliedRevisionID, p.ReviewedBy, p.ReviewNote,
		p.UpdatedAt.UTC().Format(time.RFC3339Nano), recAt, resAt, p.ID,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *ConfigStore) GetProposal(ctx context.Context, id string) (*model.Proposal, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, kind, target_key, payload_json, summary, rationale, confidence,
			proposed_by, flag_id, status, validation_errors_json, conflicts_with_json,
			diff_summary, applied_revision_id, reviewed_by, review_note,
			created_at, updated_at, reconciled_at, resolved_at
		FROM proposals WHERE id = ?
	`, id)
	p, err := scanProposal(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// ListProposals lists proposals filtered optionally by status ("active" matches all non-terminal statuses) and kind.
func (s *ConfigStore) ListProposals(ctx context.Context, status, kind string, limit int) ([]model.Proposal, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	where := bqb.Optional("WHERE")
	switch status {
	case "":
	case "active":
		where.And("status IN (?, ?, ?, ?)", "pending", "validated", "invalid", "conflicted")
	default:
		where.And("status = ?", status)
	}
	if kind != "" {
		where.And("kind = ?", kind)
	}
	qb := bqb.New(`SELECT id, kind, target_key, payload_json, summary, rationale, confidence,
			proposed_by, flag_id, status, validation_errors_json, conflicts_with_json,
			diff_summary, applied_revision_id, reviewed_by, review_note,
			created_at, updated_at, reconciled_at, resolved_at
		FROM proposals`).
		Space("?", where)
	if status == "active" {
		qb.Space("ORDER BY created_at ASC LIMIT ?", limit)
	} else {
		qb.Space("ORDER BY created_at DESC LIMIT ?", limit)
	}
	q, args, err := qb.ToSql()
	if err != nil {
		return nil, err
	}

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Proposal{}
	for rows.Next() {
		p, err := scanProposal(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanProposal(sc rowScanner) (model.Proposal, error) {
	var p model.Proposal
	var payloadStr, valJSON, confJSON, createdStr, updatedStr string
	var recAt, resAt sql.NullString
	err := sc.Scan(
		&p.ID, &p.Kind, &p.TargetKey, &payloadStr, &p.Summary, &p.Rationale, &p.Confidence,
		&p.ProposedBy, &p.FlagID, &p.Status, &valJSON, &confJSON,
		&p.DiffSummary, &p.AppliedRevisionID, &p.ReviewedBy, &p.ReviewNote,
		&createdStr, &updatedStr, &recAt, &resAt,
	)
	if err != nil {
		return model.Proposal{}, err
	}
	p.Payload = json.RawMessage(payloadStr)
	_ = json.Unmarshal([]byte(valJSON), &p.ValidationErrors)
	_ = json.Unmarshal([]byte(confJSON), &p.ConflictsWith)
	p.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
	p.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedStr)
	if recAt.Valid {
		if t, e := time.Parse(time.RFC3339Nano, recAt.String); e == nil {
			p.ReconciledAt = &t
		}
	}
	if resAt.Valid {
		if t, e := time.Parse(time.RFC3339Nano, resAt.String); e == nil {
			p.ResolvedAt = &t
		}
	}
	return p, nil
}

// --- Data Quality Flags ---

func (s *ConfigStore) CreateDataFlag(ctx context.Context, f model.DataFlag) error {
	var resAt any
	if f.ResolvedAt != nil {
		resAt = f.ResolvedAt.UTC().Format(time.RFC3339Nano)
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO data_flags (
			id, target_kind, target_id, field, reason, note, reported_by, status,
			linked_proposal_id, resolved_by, resolution_note, created_at, updated_at, resolved_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		f.ID, f.TargetKind, f.TargetID, f.Field, f.Reason, f.Note, f.ReportedBy, f.Status,
		f.LinkedProposalID, f.ResolvedBy, f.ResolutionNote,
		f.CreatedAt.UTC().Format(time.RFC3339Nano), f.UpdatedAt.UTC().Format(time.RFC3339Nano), resAt,
	)
	return err
}

func (s *ConfigStore) UpdateDataFlag(ctx context.Context, f model.DataFlag) error {
	var resAt any
	if f.ResolvedAt != nil {
		resAt = f.ResolvedAt.UTC().Format(time.RFC3339Nano)
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE data_flags SET
			status = ?, linked_proposal_id = ?, resolved_by = ?, resolution_note = ?,
			updated_at = ?, resolved_at = ?
		WHERE id = ?
	`,
		f.Status, f.LinkedProposalID, f.ResolvedBy, f.ResolutionNote,
		f.UpdatedAt.UTC().Format(time.RFC3339Nano), resAt, f.ID,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *ConfigStore) GetDataFlag(ctx context.Context, id string) (*model.DataFlag, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, target_kind, target_id, field, reason, note, reported_by, status,
			linked_proposal_id, resolved_by, resolution_note, created_at, updated_at, resolved_at
		FROM data_flags WHERE id = ?
	`, id)
	f, err := scanDataFlag(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &f, nil
}

func (s *ConfigStore) ListDataFlags(ctx context.Context, status, targetKind, targetID string, limit int) ([]model.DataFlag, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	where := bqb.Optional("WHERE")
	switch status {
	case "":
	case "active":
		where.And("status IN (?, ?)", "open", "in_review")
	default:
		where.And("status = ?", status)
	}
	if targetKind != "" {
		where.And("target_kind = ?", targetKind)
	}
	if targetID != "" {
		where.And("target_id = ?", targetID)
	}
	q, args, err := bqb.New(`SELECT id, target_kind, target_id, field, reason, note, reported_by, status,
			linked_proposal_id, resolved_by, resolution_note, created_at, updated_at, resolved_at
		FROM data_flags`).
		Space("?", where).
		Space("ORDER BY created_at DESC LIMIT ?", limit).
		ToSql()
	if err != nil {
		return nil, err
	}

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.DataFlag{}
	for rows.Next() {
		f, err := scanDataFlag(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func scanDataFlag(sc rowScanner) (model.DataFlag, error) {
	var f model.DataFlag
	var createdStr, updatedStr string
	var resAt sql.NullString
	err := sc.Scan(
		&f.ID, &f.TargetKind, &f.TargetID, &f.Field, &f.Reason, &f.Note, &f.ReportedBy, &f.Status,
		&f.LinkedProposalID, &f.ResolvedBy, &f.ResolutionNote, &createdStr, &updatedStr, &resAt,
	)
	if err != nil {
		return model.DataFlag{}, err
	}
	f.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
	f.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedStr)
	if resAt.Valid {
		if t, e := time.Parse(time.RFC3339Nano, resAt.String); e == nil {
			f.ResolvedAt = &t
		}
	}
	return f, nil
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
