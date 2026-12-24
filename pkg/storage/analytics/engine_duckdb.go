//go:build cgo

package analytics

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	_ "github.com/duckdb/duckdb-go/v2"

	"github.com/elee1766/shepherd/pkg/storage/eventlog"
)

// Available reports whether embedded DuckDB is compiled into this binary.
func Available() bool { return true }

// Engine runs an embedded in-memory DuckDB instance over Shepherd's Hive-partitioned
// zstd-Parquet event logs (`dns_logs`, `flow_logs`, `alert_logs`) and optional
// read-only SQLite `config.db` catalog (`cfg`).
type Engine struct {
	db               *sql.DB
	eventLog         *eventlog.Engine
	configDBPath     string
	configDBAttached bool
	queryTimeout     time.Duration
	maxRows          int
	flushBeforeQuery bool
	logger           *slog.Logger

	viewMu       sync.Mutex
	streamActive map[string]bool
}

// Open initializes an embedded in-memory DuckDB analytics engine bound to opts.EventLog.
func Open(ctx context.Context, opts Options) (*Engine, error) {
	if opts.EventLog == nil {
		return nil, fmt.Errorf("analytics: EventLog is required")
	}
	if opts.MemoryLimit == "" {
		opts.MemoryLimit = DefaultMemoryLimit
	}
	if opts.Threads <= 0 {
		opts.Threads = DefaultThreads
	}
	if opts.QueryTimeout <= 0 {
		opts.QueryTimeout = DefaultQueryTimeout
	}
	if opts.MaxRows <= 0 {
		opts.MaxRows = DefaultMaxRows
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}

	db, err := sql.Open("duckdb", "")
	if err != nil {
		return nil, fmt.Errorf("analytics: open duckdb: %w", err)
	}
	// Single connection backs the :memory: catalog; DuckDB parallelizes query execution internally.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("analytics: ping duckdb: %w", err)
	}

	initStmts := []string{
		fmt.Sprintf("SET memory_limit = '%s'", escapeSQLString(opts.MemoryLimit)),
		fmt.Sprintf("SET threads = %d", opts.Threads),
		"SET autoinstall_known_extensions = false",
		"SET allow_community_extensions = false",
		"SET TimeZone = 'UTC'",
	}
	for _, stmt := range initStmts {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("analytics: %s: %w", stmt, err)
		}
	}

	eng := &Engine{
		db:               db,
		eventLog:         opts.EventLog,
		configDBPath:     opts.ConfigDBPath,
		queryTimeout:     opts.QueryTimeout,
		maxRows:          opts.MaxRows,
		flushBeforeQuery: opts.FlushBeforeQuery,
		logger:           opts.Logger,
		streamActive:     make(map[string]bool, 3),
	}

	var absConfigDBPath string
	if opts.ConfigDBPath != "" {
		cfgPath := opts.ConfigDBPath
		if p, err := filepath.Abs(cfgPath); err == nil {
			cfgPath = p
		}
		if _, statErr := os.Stat(cfgPath); statErr == nil {
			attachSQL := fmt.Sprintf("ATTACH '%s' AS cfg (TYPE sqlite, READ_ONLY)", escapeSQLString(filepath.ToSlash(cfgPath)))
			if _, attachErr := db.ExecContext(ctx, attachSQL); attachErr != nil {
				opts.Logger.Debug("analytics: sqlite extension unavailable for config.db attach", "err", attachErr)
			} else {
				eng.configDBAttached = true
				absConfigDBPath = cfgPath
			}
		}
	}

	if err := eng.RefreshViews(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}

	// Restrict DuckDB filesystem access strictly to the eventlog directory (and optional
	// attached config.db) before locking configuration so user SQL cannot read arbitrary
	// host files (e.g. read_text('/etc/shadow')).
	eventLogDir := opts.EventLog.Dir()
	if absDir, err := filepath.Abs(eventLogDir); err == nil {
		eventLogDir = absDir
	}
	allowDirSQL := fmt.Sprintf("SET allowed_directories = ['%s']", escapeSQLString(filepath.ToSlash(eventLogDir)))
	if _, err := db.ExecContext(ctx, allowDirSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("analytics: set allowed_directories: %w", err)
	}
	if eng.configDBAttached && absConfigDBPath != "" {
		slashCfg := filepath.ToSlash(absConfigDBPath)
		allowPathsSQL := fmt.Sprintf(
			"SET allowed_paths = ['%s', '%s', '%s']",
			escapeSQLString(slashCfg),
			escapeSQLString(slashCfg+"-wal"),
			escapeSQLString(slashCfg+"-shm"),
		)
		if _, err := db.ExecContext(ctx, allowPathsSQL); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("analytics: set allowed_paths: %w", err)
		}
	}
	if _, err := db.ExecContext(ctx, "SET enable_external_access = false"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("analytics: disable external access: %w", err)
	}

	if _, err := db.ExecContext(ctx, "SET lock_configuration = true"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("analytics: lock configuration: %w", err)
	}

	return eng, nil
}

// ConfigDBAttached reports whether Shepherd's SQLite config.db is attached as catalog `cfg`.
func (e *Engine) ConfigDBAttached() bool {
	return e != nil && e.configDBAttached
}

// RefreshViews recreates the `dns_logs`, `flow_logs`, and `alert_logs` views to
// reflect whether each stream currently has Parquet files on disk.
func (e *Engine) RefreshViews(ctx context.Context) error {
	e.viewMu.Lock()
	defer e.viewMu.Unlock()
	return e.syncViewsLocked(ctx, true)
}

func (e *Engine) syncViewsLocked(ctx context.Context, force bool) error {
	views := []struct {
		stream string
		view   string
	}{
		{eventlog.StreamDNS, "dns_logs"},
		{eventlog.StreamFlows, "flow_logs"},
		{eventlog.StreamAlerts, "alert_logs"},
	}
	for _, v := range views {
		hasFiles := e.eventLog.HasParquetFiles(v.stream)
		prev, known := e.streamActive[v.stream]
		if !force && known && prev == hasFiles {
			continue
		}
		var ddl string
		if hasFiles {
			glob := e.eventLog.ParquetGlob(v.stream)
			if absGlob, err := filepath.Abs(glob); err == nil {
				glob = filepath.ToSlash(absGlob)
			}
			glob = escapeSQLString(glob)
			ddl = fmt.Sprintf(
				"CREATE OR REPLACE VIEW %s AS SELECT * FROM read_parquet('%s', hive_partitioning=true, union_by_name=true)",
				v.view, glob,
			)
		} else {
			ddl = fmt.Sprintf("CREATE OR REPLACE VIEW %s AS %s", v.view, eventlog.EmptyViewSQL(v.stream))
		}
		if _, err := e.db.ExecContext(ctx, ddl); err != nil {
			return fmt.Errorf("analytics: create view %s: %w", v.view, err)
		}
		e.streamActive[v.stream] = hasFiles
	}
	return nil
}

// Query executes a single validated read-only SQL query against the embedded DuckDB
// engine with context timeout and MaxRows truncation guardrails.
func (e *Engine) Query(ctx context.Context, rawSQL string, args ...any) (*QueryResult, error) {
	if e == nil || e.db == nil {
		return nil, ErrUnavailable
	}
	cleanSQL, err := ValidateReadOnlySQL(rawSQL)
	if err != nil {
		return nil, err
	}

	if e.flushBeforeQuery {
		if err := e.eventLog.Flush(); err != nil {
			return nil, fmt.Errorf("analytics: flush eventlog: %w", err)
		}
	}

	qctx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && e.queryTimeout > 0 {
		qctx, cancel = context.WithTimeout(ctx, e.queryTimeout)
		defer cancel()
	}

	e.viewMu.Lock()
	if err := e.syncViewsLocked(qctx, false); err != nil {
		e.viewMu.Unlock()
		return nil, err
	}
	e.viewMu.Unlock()

	start := time.Now()
	rows, err := e.db.QueryContext(qctx, cleanSQL, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	colTypes, err := rows.ColumnTypes()
	if err != nil {
		return nil, err
	}
	cols := make([]ColumnMeta, len(colTypes))
	for i, ct := range colTypes {
		cols[i] = ColumnMeta{
			Name:         ct.Name(),
			DatabaseType: ct.DatabaseTypeName(),
		}
	}

	resultRows := make([][]any, 0, min(e.maxRows, 256))
	truncated := false
	scanVals := make([]any, len(cols))
	scanPtrs := make([]any, len(cols))
	for i := range scanVals {
		scanPtrs[i] = &scanVals[i]
	}

	for rows.Next() {
		if len(resultRows) >= e.maxRows {
			truncated = true
			break
		}
		if err := rows.Scan(scanPtrs...); err != nil {
			return nil, err
		}
		row := make([]any, len(cols))
		for i, v := range scanVals {
			switch tv := v.(type) {
			case []byte:
				row[i] = string(tv)
			default:
				row[i] = tv
			}
		}
		resultRows = append(resultRows, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return &QueryResult{
		Columns:    cols,
		Rows:       resultRows,
		RowCount:   len(resultRows),
		Truncated:  truncated,
		DurationMs: float64(time.Since(start).Microseconds()) / 1000.0,
	}, nil
}

// Close releases the embedded DuckDB instance.
func (e *Engine) Close() error {
	if e == nil || e.db == nil {
		return nil
	}
	return e.db.Close()
}
