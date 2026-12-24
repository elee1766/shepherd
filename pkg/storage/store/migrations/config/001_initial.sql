-- +goose Up
CREATE TABLE desired_state (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	revision_id INTEGER NOT NULL,
	state_json TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE config_revisions (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	created_at TEXT NOT NULL,
	actor TEXT NOT NULL,
	summary TEXT NOT NULL,
	diff_summary TEXT NOT NULL,
	state_json TEXT NOT NULL
);

CREATE TABLE users (
	id TEXT PRIMARY KEY,
	username TEXT NOT NULL UNIQUE,
	password_hash TEXT NOT NULL,
	role TEXT NOT NULL,
	created_at TEXT NOT NULL
);

CREATE TABLE sessions (
	token_hash TEXT PRIMARY KEY,
	user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	created_at TEXT NOT NULL,
	expires_at TEXT NOT NULL
);
CREATE INDEX idx_sessions_expires ON sessions(expires_at);

CREATE TABLE api_tokens (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	prefix TEXT NOT NULL,
	token_hash TEXT NOT NULL UNIQUE,
	scope TEXT NOT NULL,
	created_by TEXT NOT NULL,
	created_at TEXT NOT NULL,
	last_used_at TEXT,
	expires_at TEXT
);

CREATE TABLE audit_log (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	created_at TEXT NOT NULL,
	actor TEXT NOT NULL,
	action TEXT NOT NULL,
	target TEXT NOT NULL,
	detail TEXT NOT NULL
);
CREATE INDEX idx_audit_created ON audit_log(created_at DESC);

CREATE TABLE proposals (
	id TEXT PRIMARY KEY,
	kind TEXT NOT NULL,
	target_key TEXT NOT NULL DEFAULT '',
	payload_json TEXT NOT NULL,
	summary TEXT NOT NULL DEFAULT '',
	rationale TEXT NOT NULL DEFAULT '',
	confidence REAL NOT NULL DEFAULT 0.5,
	proposed_by TEXT NOT NULL,
	flag_id TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL,
	validation_errors_json TEXT NOT NULL DEFAULT '[]',
	conflicts_with_json TEXT NOT NULL DEFAULT '[]',
	diff_summary TEXT NOT NULL DEFAULT '',
	applied_revision_id INTEGER NOT NULL DEFAULT 0,
	reviewed_by TEXT NOT NULL DEFAULT '',
	review_note TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	reconciled_at TEXT,
	resolved_at TEXT
);
CREATE INDEX idx_proposals_status ON proposals(status, created_at ASC);
CREATE INDEX idx_proposals_target ON proposals(target_key);

CREATE TABLE data_flags (
	id TEXT PRIMARY KEY,
	target_kind TEXT NOT NULL,
	target_id TEXT NOT NULL,
	field TEXT NOT NULL DEFAULT '',
	reason TEXT NOT NULL,
	note TEXT NOT NULL DEFAULT '',
	reported_by TEXT NOT NULL,
	status TEXT NOT NULL,
	linked_proposal_id TEXT NOT NULL DEFAULT '',
	resolved_by TEXT NOT NULL DEFAULT '',
	resolution_note TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	resolved_at TEXT
);
CREATE INDEX idx_data_flags_status ON data_flags(status, created_at DESC);
CREATE INDEX idx_data_flags_target ON data_flags(target_kind, target_id);

-- +goose Down
DROP TABLE IF EXISTS data_flags;
DROP TABLE IF EXISTS proposals;
DROP TABLE IF EXISTS audit_log;
DROP TABLE IF EXISTS api_tokens;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS config_revisions;
DROP TABLE IF EXISTS desired_state;
