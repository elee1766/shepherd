package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/elee1766/shepherd/pkg/model"
)

var (
	ErrNotFound            = errors.New("not found")
	ErrAlreadyBootstrapped = errors.New("already bootstrapped")
	ErrLastAdmin           = errors.New("cannot delete last admin user")
)

// ConfigStore manages config.db: desired state, revisions, auth users/sessions/tokens, and audit log.
type ConfigStore struct {
	db   *sql.DB
	path string
}

func (s *ConfigStore) Close() error { return s.db.Close() }
func (s *ConfigStore) Path() string { return s.path }

// BackupTo creates a clean, consistent online SQLite backup at dstPath using VACUUM INTO
// a temporary file in the destination directory and atomically renaming it into place.
func (s *ConfigStore) BackupTo(ctx context.Context, dstPath string) error {
	if dstPath == "" {
		return errors.New("backup destination path is required")
	}
	dir := filepath.Dir(dstPath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create backup dir: %w", err)
	}
	tmpFile, err := os.CreateTemp(dir, ".shepherd-backup-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp backup path: %w", err)
	}
	tmpPath := tmpFile.Name()
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("prepare temp backup path: %w", err)
	}
	// SQLite VACUUM INTO requires the destination file not to exist yet.
	if err := os.Remove(tmpPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("clear temp backup path: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("sqlite vacuum into: %w", err)
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("finalize backup: %w", err)
	}
	return nil
}

// LoadDesiredState returns the current active DesiredState and revision ID.
// If no state has been saved yet, it initializes and persists DefaultDesiredState.
func (s *ConfigStore) LoadDesiredState(ctx context.Context) (*model.DesiredState, int64, error) {
	var revID int64
	var stateJSON string
	err := s.db.QueryRowContext(ctx, `SELECT revision_id, state_json FROM desired_state WHERE id = 1`).Scan(&revID, &stateJSON)
	if errors.Is(err, sql.ErrNoRows) {
		def := model.DefaultDesiredState()
		rev, saveErr := s.SaveDesiredState(ctx, def, "system", "initial default state", "initial")
		if saveErr != nil {
			return nil, 0, saveErr
		}
		return def, rev.ID, nil
	}
	if err != nil {
		return nil, 0, err
	}
	var st model.DesiredState
	if err := json.Unmarshal([]byte(stateJSON), &st); err != nil {
		return nil, 0, fmt.Errorf("unmarshal desired state: %w", err)
	}
	st.NormalizeSlices()
	return &st, revID, nil
}

// SaveDesiredState atomically inserts a new revision and updates desired_state.
func (s *ConfigStore) SaveDesiredState(ctx context.Context, st *model.DesiredState, actor, summary, diffSummary string) (*model.ConfigRevision, error) {
	stCopy := st.Clone()
	raw, err := json.Marshal(stCopy)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	nowStr := formatSQLiteTime(now)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO config_revisions (created_at, actor, summary, diff_summary, state_json) VALUES (?, ?, ?, ?, ?)`,
		nowStr, actor, summary, diffSummary, string(raw),
	)
	if err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	revID, err := res.LastInsertId()
	if err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO desired_state (id, revision_id, state_json, updated_at) VALUES (1, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET revision_id = excluded.revision_id, state_json = excluded.state_json, updated_at = excluded.updated_at
	`, revID, string(raw), nowStr)
	if err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO audit_log (created_at, actor, action, target, detail) VALUES (?, ?, ?, ?, ?)`,
		nowStr, actor, "config.apply", fmt.Sprintf("revision:%d", revID), summary,
	)
	if err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &model.ConfigRevision{
		ID:          revID,
		CreatedAt:   now,
		Actor:       actor,
		Summary:     summary,
		DiffSummary: diffSummary,
		StateJSON:   string(raw),
	}, nil
}

func (s *ConfigStore) ListRevisions(ctx context.Context, limit int) ([]model.ConfigRevision, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, created_at, actor, summary, diff_summary FROM config_revisions ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.ConfigRevision{}
	for rows.Next() {
		var r model.ConfigRevision
		var ts string
		if err := rows.Scan(&r.ID, &ts, &r.Actor, &r.Summary, &r.DiffSummary); err != nil {
			return nil, err
		}
		r.CreatedAt, _ = time.Parse(time.RFC3339Nano, ts)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *ConfigStore) GetRevision(ctx context.Context, id int64) (*model.ConfigRevision, *model.DesiredState, error) {
	var r model.ConfigRevision
	var ts string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, created_at, actor, summary, diff_summary, state_json FROM config_revisions WHERE id = ?`, id,
	).Scan(&r.ID, &ts, &r.Actor, &r.Summary, &r.DiffSummary, &r.StateJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	r.CreatedAt, _ = time.Parse(time.RFC3339Nano, ts)
	var st model.DesiredState
	if err := json.Unmarshal([]byte(r.StateJSON), &st); err != nil {
		return nil, nil, err
	}
	st.NormalizeSlices()
	return &r, &st, nil
}

// GetPreviousRevision returns the latest revision with ID strictly less than beforeID.
func (s *ConfigStore) GetPreviousRevision(ctx context.Context, beforeID int64) (*model.ConfigRevision, *model.DesiredState, error) {
	var r model.ConfigRevision
	var ts string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, created_at, actor, summary, diff_summary, state_json FROM config_revisions WHERE id < ? ORDER BY id DESC LIMIT 1`, beforeID,
	).Scan(&r.ID, &ts, &r.Actor, &r.Summary, &r.DiffSummary, &r.StateJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	r.CreatedAt, _ = time.Parse(time.RFC3339Nano, ts)
	var st model.DesiredState
	if err := json.Unmarshal([]byte(r.StateJSON), &st); err != nil {
		return nil, nil, err
	}
	st.NormalizeSlices()
	return &r, &st, nil
}

// --- Users, Sessions, Tokens & Audit ---

func (s *ConfigStore) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM users`).Scan(&n)
	return n, err
}

func (s *ConfigStore) CreateUser(ctx context.Context, u model.User) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO users (id, username, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)`,
		u.ID, u.Username, u.PasswordHash, u.Role, formatSQLiteTime(u.CreatedAt),
	)
	return err
}

// BootstrapAdminUser atomically creates the initial admin user if and only if no users exist yet.
func (s *ConfigStore) BootstrapAdminUser(ctx context.Context, u model.User) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()

	var count int
	if err := conn.QueryRowContext(ctx, `SELECT COUNT(1) FROM users`).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return ErrAlreadyBootstrapped
	}
	if _, err := conn.ExecContext(ctx,
		`INSERT INTO users (id, username, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)`,
		u.ID, u.Username, u.PasswordHash, u.Role, formatSQLiteTime(u.CreatedAt),
	); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return err
	}
	committed = true
	return nil
}

func (s *ConfigStore) GetUserByUsername(ctx context.Context, username string) (*model.User, error) {
	var u model.User
	var ts string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, username, password_hash, role, created_at FROM users WHERE username = ?`, username,
	).Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &ts)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	u.CreatedAt, _ = time.Parse(time.RFC3339Nano, ts)
	return &u, nil
}

func (s *ConfigStore) GetUserByID(ctx context.Context, id string) (*model.User, error) {
	var u model.User
	var ts string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, username, password_hash, role, created_at FROM users WHERE id = ?`, id,
	).Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &ts)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	u.CreatedAt, _ = time.Parse(time.RFC3339Nano, ts)
	return &u, nil
}

func (s *ConfigStore) ListUsers(ctx context.Context) ([]model.User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, username, role, created_at FROM users ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.User{}
	for rows.Next() {
		var u model.User
		var ts string
		if err := rows.Scan(&u.ID, &u.Username, &u.Role, &ts); err != nil {
			return nil, err
		}
		u.CreatedAt, _ = time.Parse(time.RFC3339Nano, ts)
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *ConfigStore) DeleteUser(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteUserSafe atomically deletes a user unless doing so would leave zero admin users.
func (s *ConfigStore) DeleteUserSafe(ctx context.Context, id string) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()

	var role string
	err = conn.QueryRowContext(ctx, `SELECT role FROM users WHERE id = ?`, id).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if role == "admin" {
		var adminCount int
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(1) FROM users WHERE role = 'admin'`).Scan(&adminCount); err != nil {
			return err
		}
		if adminCount <= 1 {
			return ErrLastAdmin
		}
	}
	res, err := conn.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return err
	}
	committed = true
	return nil
}

func (s *ConfigStore) CreateSession(ctx context.Context, tokenHash, userID string, expiresAt time.Time) error {
	now := formatSQLiteTime(time.Now())
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)`,
		tokenHash, userID, now, formatSQLiteTime(expiresAt),
	)
	return err
}

func (s *ConfigStore) GetSessionUser(ctx context.Context, tokenHash string) (*model.User, error) {
	var u model.User
	var uCreated, expStr string
	err := s.db.QueryRowContext(ctx, `
		SELECT u.id, u.username, u.password_hash, u.role, u.created_at, s.expires_at
		FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = ?
	`, tokenHash).Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &uCreated, &expStr)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	exp, err := time.Parse(time.RFC3339Nano, expStr)
	if err != nil || time.Now().UTC().After(exp) {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, tokenHash)
		return nil, ErrNotFound
	}
	u.CreatedAt, _ = time.Parse(time.RFC3339Nano, uCreated)
	return &u, nil
}

func (s *ConfigStore) DeleteSession(ctx context.Context, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, tokenHash)
	return err
}

func (s *ConfigStore) CreateAPIToken(ctx context.Context, t model.APIToken) error {
	var exp any
	if t.ExpiresAt != nil {
		exp = formatSQLiteTime(*t.ExpiresAt)
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO api_tokens (id, name, prefix, token_hash, scope, created_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		t.ID, t.Name, t.Prefix, t.TokenHash, t.Scope, t.CreatedBy, formatSQLiteTime(t.CreatedAt), exp,
	)
	return err
}

func (s *ConfigStore) GetAPITokenByHash(ctx context.Context, tokenHash string) (*model.APIToken, error) {
	var t model.APIToken
	var createdStr string
	var lastUsed, expStr sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, prefix, token_hash, scope, created_by, created_at, last_used_at, expires_at
		FROM api_tokens WHERE token_hash = ?
	`, tokenHash).Scan(&t.ID, &t.Name, &t.Prefix, &t.TokenHash, &t.Scope, &t.CreatedBy, &createdStr, &lastUsed, &expStr)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	t.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
	if lastUsed.Valid {
		if v, e := time.Parse(time.RFC3339Nano, lastUsed.String); e == nil {
			t.LastUsedAt = &v
		}
	}
	if expStr.Valid {
		v, e := time.Parse(time.RFC3339Nano, expStr.String)
		if e != nil || time.Now().UTC().After(v) {
			return nil, ErrNotFound
		}
		t.ExpiresAt = &v
	}
	_, _ = s.db.ExecContext(ctx, `UPDATE api_tokens SET last_used_at = ? WHERE id = ?`, formatSQLiteTime(time.Now()), t.ID)
	return &t, nil
}

func (s *ConfigStore) ListAPITokens(ctx context.Context) ([]model.APIToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, prefix, scope, created_by, created_at, last_used_at, expires_at FROM api_tokens ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.APIToken{}
	for rows.Next() {
		var t model.APIToken
		var createdStr string
		var lastUsed, expStr sql.NullString
		if err := rows.Scan(&t.ID, &t.Name, &t.Prefix, &t.Scope, &t.CreatedBy, &createdStr, &lastUsed, &expStr); err != nil {
			return nil, err
		}
		t.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
		if lastUsed.Valid {
			if v, e := time.Parse(time.RFC3339Nano, lastUsed.String); e == nil {
				t.LastUsedAt = &v
			}
		}
		if expStr.Valid {
			if v, e := time.Parse(time.RFC3339Nano, expStr.String); e == nil {
				t.ExpiresAt = &v
			}
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *ConfigStore) DeleteAPIToken(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM api_tokens WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *ConfigStore) AppendAudit(ctx context.Context, actor, action, target, detail string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO audit_log (created_at, actor, action, target, detail) VALUES (?, ?, ?, ?, ?)`,
		formatSQLiteTime(time.Now()), actor, action, target, detail,
	)
	return err
}

func (s *ConfigStore) ListAudit(ctx context.Context, limit int) ([]model.AuditEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, created_at, actor, action, target, detail FROM audit_log ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.AuditEntry{}
	for rows.Next() {
		var a model.AuditEntry
		var ts string
		if err := rows.Scan(&a.ID, &ts, &a.Actor, &a.Action, &a.Target, &a.Detail); err != nil {
			return nil, err
		}
		a.CreatedAt, _ = time.Parse(time.RFC3339Nano, ts)
		out = append(out, a)
	}
	return out, rows.Err()
}
