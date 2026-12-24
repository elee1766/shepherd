//go:build !cgo

package analytics

import "context"

// Available reports whether embedded DuckDB is compiled into this binary.
func Available() bool { return false }

// Engine is a compile-time stub when Shepherd is built with CGO_ENABLED=0.
type Engine struct{}

func Open(_ context.Context, _ Options) (*Engine, error) {
	return nil, ErrUnavailable
}

func (e *Engine) ConfigDBAttached() bool { return false }

func (e *Engine) RefreshViews(_ context.Context) error { return ErrUnavailable }

func (e *Engine) Query(_ context.Context, _ string, _ ...any) (*QueryResult, error) {
	return nil, ErrUnavailable
}

func (e *Engine) Close() error { return nil }
