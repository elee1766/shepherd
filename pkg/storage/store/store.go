package store

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/pressly/goose/v3"
	_ "modernc.org/sqlite"
)

// sqliteTimeFormat uses fixed-width 9-digit fractional UTC timestamps so SQLite
// lexicographical ORDER BY matches chronological order even for sub-second timestamps.
const sqliteTimeFormat = "2006-01-02T15:04:05.000000000Z"

func formatSQLiteTime(t time.Time) string {
	return t.UTC().Format(sqliteTimeFormat)
}

//go:embed migrations/config/*.sql
var configMigrationsFS embed.FS

//go:embed migrations/telemetry/*.sql
var telemetryMigrationsFS embed.FS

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

	if err := runMigrations(ctx, cfgDB, configMigrationsFS, "migrations/config"); err != nil {
		_ = cfgDB.Close()
		_ = telDB.Close()
		return nil, fmt.Errorf("migrate config db: %w", err)
	}
	if err := runMigrations(ctx, telDB, telemetryMigrationsFS, "migrations/telemetry"); err != nil {
		_ = cfgDB.Close()
		_ = telDB.Close()
		return nil, fmt.Errorf("migrate telemetry db: %w", err)
	}

	return &Stores{
		Config:    &ConfigStore{db: cfgDB, path: configPath},
		Telemetry: &TelemetryStore{db: telDB, path: telemetryPath},
	}, nil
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

func runMigrations(ctx context.Context, db *sql.DB, fsys fs.FS, dir string) error {
	subFS, err := fs.Sub(fsys, dir)
	if err != nil {
		return fmt.Errorf("sub fs %q: %w", dir, err)
	}
	provider, err := goose.NewProvider(goose.DialectSQLite3, db, subFS, goose.WithLogger(goose.NopLogger()))
	if err != nil {
		return fmt.Errorf("init goose provider (%s): %w", dir, err)
	}
	if _, err := provider.Up(ctx); err != nil {
		return fmt.Errorf("goose up (%s): %w", dir, err)
	}
	return nil
}
