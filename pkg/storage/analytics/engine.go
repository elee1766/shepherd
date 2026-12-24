package analytics

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode"

	"github.com/elee1766/shepherd/pkg/storage/eventlog"
)

var (
	// ErrUnavailable is returned when Shepherd was compiled without CGO/DuckDB support.
	ErrUnavailable = errors.New("analytics: embedded DuckDB requires CGO")
	// ErrEmptyQuery is returned when a SQL query contains no executable statement.
	ErrEmptyQuery = errors.New("analytics: SQL query is empty")
	// ErrReadOnlyViolation is returned when a SQL query attempts mutations, DDL, or stacked statements.
	ErrReadOnlyViolation = errors.New("analytics: only single read-only SQL queries are permitted")
)

const (
	DefaultMemoryLimit  = "512MB"
	DefaultThreads      = 4
	DefaultQueryTimeout = 30 * time.Second
	DefaultMaxRows      = 10_000
)

// Options configures the embedded DuckDB SQL analytics Engine.
type Options struct {
	EventLog *eventlog.Engine
	// ConfigDBPath optionally attaches Shepherd's SQLite config.db read-only as `cfg`
	// when DuckDB's sqlite extension is available in the build/runtime.
	ConfigDBPath string
	// MemoryLimit bounds DuckDB's RAM ceiling (e.g. "512MB", "2GB"). Defaults to DefaultMemoryLimit.
	MemoryLimit string
	// Threads bounds DuckDB query worker threads (<=0 uses DefaultThreads).
	Threads int
	// QueryTimeout bounds individual query execution time (<=0 uses DefaultQueryTimeout).
	QueryTimeout time.Duration
	// MaxRows caps returned rows per Query call (<=0 uses DefaultMaxRows).
	MaxRows int
	// FlushBeforeQuery flushes pending eventlog WAL buffers to Parquet before executing SQL.
	FlushBeforeQuery bool
	Logger           *slog.Logger
}

// ColumnMeta describes a result column returned by DuckDB.
type ColumnMeta struct {
	Name         string `json:"name"`
	DatabaseType string `json:"database_type"`
}

// QueryResult holds tabular rows from a read-only SQL query.
type QueryResult struct {
	Columns    []ColumnMeta `json:"columns"`
	Rows       [][]any      `json:"rows"`
	RowCount   int          `json:"row_count"`
	Truncated  bool         `json:"truncated"`
	DurationMs float64      `json:"duration_ms"`
}

var allowedLeadingKeywords = map[string]struct{}{
	"SELECT":    {},
	"WITH":      {},
	"FROM":      {},
	"EXPLAIN":   {},
	"DESCRIBE":  {},
	"SHOW":      {},
	"SUMMARIZE": {},
	"PIVOT":     {},
	"UNPIVOT":   {},
	"VALUES":    {},
}

var forbiddenKeywords = map[string]struct{}{
	"INSERT":      {},
	"UPDATE":      {},
	"DELETE":      {},
	"MERGE":       {},
	"DROP":        {},
	"CREATE":      {},
	"ALTER":       {},
	"TRUNCATE":    {},
	"COPY":        {},
	"ATTACH":      {},
	"DETACH":      {},
	"INSTALL":     {},
	"LOAD":        {},
	"SET":         {},
	"RESET":       {},
	"PRAGMA":      {},
	"EXPORT":      {},
	"IMPORT":      {},
	"CALL":        {},
	"VACUUM":      {},
	"CHECKPOINT":  {},
	"PREPARE":     {},
	"EXECUTE":     {},
	"DEALLOCATE":  {},
	"BEGIN":       {},
	"COMMIT":      {},
	"ROLLBACK":    {},
	"TRANSACTION": {},
	"ABORT":       {},
	"USE":         {},
}

// ValidateReadOnlySQL enforces that raw is a single read-only SQL query with no
// stacked statements, DDL, DML, file writes (COPY), or configuration mutations.
func ValidateReadOnlySQL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", ErrEmptyQuery
	}

	var firstKeyword string
	sawSemicolon := false

	i := 0
	n := len(trimmed)
	for i < n {
		c := trimmed[i]

		// Skip whitespace
		if unicode.IsSpace(rune(c)) {
			i++
			continue
		}

		// Skip single-line comments (-- ...)
		if c == '-' && i+1 < n && trimmed[i+1] == '-' {
			i += 2
			for i < n && trimmed[i] != '\n' {
				i++
			}
			continue
		}

		// Skip nested block comments (/* ... /* ... */ ... */)
		if c == '/' && i+1 < n && trimmed[i+1] == '*' {
			i += 2
			depth := 1
			for i < n && depth > 0 {
				if trimmed[i] == '/' && i+1 < n && trimmed[i+1] == '*' {
					depth++
					i += 2
					continue
				}
				if trimmed[i] == '*' && i+1 < n && trimmed[i+1] == '/' {
					depth--
					i += 2
					continue
				}
				i++
			}
			if depth != 0 {
				return "", fmt.Errorf("%w: unterminated block comment", ErrReadOnlyViolation)
			}
			continue
		}

		if sawSemicolon {
			// Non-whitespace/comment token after a semicolon indicates stacked statements.
			return "", fmt.Errorf("%w: multiple statements are not allowed", ErrReadOnlyViolation)
		}

		if c == ';' {
			sawSemicolon = true
			i++
			continue
		}

		// Reject dollar-quoted strings ($ / $$ / $tag$) which could desync lexical analysis.
		if c == '$' {
			return "", fmt.Errorf("%w: dollar-quoted strings are not allowed", ErrReadOnlyViolation)
		}

		// Skip single-quoted string literals ('...') and reject unterminated literals.
		if c == '\'' {
			i++
			closed := false
			for i < n {
				if trimmed[i] == '\'' {
					if i+1 < n && trimmed[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return "", fmt.Errorf("%w: unterminated string literal", ErrReadOnlyViolation)
			}
			continue
		}

		// Skip double-quoted identifiers ("...") and reject unterminated identifiers.
		if c == '"' {
			i++
			closed := false
			for i < n {
				if trimmed[i] == '"' {
					if i+1 < n && trimmed[i+1] == '"' {
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return "", fmt.Errorf("%w: unterminated quoted identifier", ErrReadOnlyViolation)
			}
			continue
		}

		// Read SQL keyword / identifier
		if isIdentStart(c) {
			start := i
			i++
			for i < n && isIdentCont(trimmed[i]) {
				i++
			}
			word := strings.ToUpper(trimmed[start:i])
			// Reject escape string literals (E'...') to avoid backslash-escape lexer desync.
			if word == "E" && i < n && trimmed[i] == '\'' {
				return "", fmt.Errorf("%w: escape string literals are not allowed", ErrReadOnlyViolation)
			}
			if firstKeyword == "" {
				firstKeyword = word
				if _, ok := allowedLeadingKeywords[word]; !ok {
					return "", fmt.Errorf("%w: leading keyword %s is not allowed", ErrReadOnlyViolation, word)
				}
			} else if _, bad := forbiddenKeywords[word]; bad {
				return "", fmt.Errorf("%w: keyword %s is not allowed", ErrReadOnlyViolation, word)
			}
			continue
		}

		i++
	}

	if firstKeyword == "" {
		return "", ErrEmptyQuery
	}
	return strings.TrimRight(strings.TrimSpace(trimmed), ";"), nil
}

func isIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isIdentCont(b byte) bool {
	return isIdentStart(b) || (b >= '0' && b <= '9')
}

func escapeSQLString(s string) string {
	return strings.ReplaceAll(s, "'", "''")
}
