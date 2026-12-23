package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
)

// Stores wraps the dual SQLite databases:
// - Config (config.db): desired state, revisions, auth, audit log
// - Telemetry (telemetry.db): leases, discovered devices, DNS query log, TSDB metrics, alerts
type Stores struct {
	Config    *ConfigStore
	Telemetry *TelemetryStore
}

// Open initializes both config.db and telemetry.db inside dataDir.
func Open(ctx context.Context, dataDir string) (*Stores, error) {
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	return OpenPaths(ctx, filepath.Join(dataDir, "config.db"), filepath.Join(dataDir, "telemetry.db"))
}

// OpenPaths opens config.db and telemetry.db at explicit paths (useful for tests & custom deployments).
func OpenPaths(ctx context.Context, configPath, telemetryPath string) (*Stores, error) {
	cfgDB, err := openSQLite(ctx, configPath)
	if err != nil {
		return nil, fmt.Errorf("open config db: %w", err)
	}
	telDB, err := openSQLite(ctx, telemetryPath)
	if err != nil {
		_ = cfgDB.Close()
		return nil, fmt.Errorf("open telemetry db: %w", err)
	}

	cs := &ConfigStore{db: cfgDB, path: configPath}
	if err := cs.migrate(ctx); err != nil {
		_ = cfgDB.Close()
		_ = telDB.Close()
		return nil, fmt.Errorf("migrate config db: %w", err)
	}

	ts := &TelemetryStore{db: telDB, path: telemetryPath}
	if err := ts.migrate(ctx); err != nil {
		_ = cfgDB.Close()
		_ = telDB.Close()
		return nil, fmt.Errorf("migrate telemetry db: %w", err)
	}

	return &Stores{Config: cs, Telemetry: ts}, nil
}

// Close closes both underlying SQLite databases.
func (s *Stores) Close() error {
	var firstErr error
	if s.Config != nil {
		if err := s.Config.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.Telemetry != nil {
		if err := s.Telemetry.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func openSQLite(ctx context.Context, path string) (*sql.DB, error) {
	if path != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return nil, err
		}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	// Single connection serializes writers cleanly under WAL mode, eliminating SQLITE_BUSY races.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA temp_store=MEMORY;",
	}
	for _, p := range pragmas {
		if _, err := db.ExecContext(ctx, p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("exec %q: %w", p, err)
		}
	}
	return db, nil
}

type migration struct {
	version int
	sql     string
}

func runMigrations(ctx context.Context, db *sql.DB, migrations []migration) error {
	if _, err := db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version INTEGER PRIMARY KEY,
			applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
		);
	`); err != nil {
		return err
	}

	for _, m := range migrations {
		var exists int
		err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM schema_migrations WHERE version = ?`, m.version).Scan(&exists)
		if err != nil {
			return err
		}
		if exists > 0 {
			continue
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, m.sql); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migration %d: %w", m.version, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version) VALUES (?)`, m.version); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}
