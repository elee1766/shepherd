package daemon

import (
	"context"
	"log/slog"
	"time"

	"go.uber.org/fx"
	"go.uber.org/fx/fxevent"
)

// Options configures the Shepherd unified daemon.
type Options struct {
	Version            string
	DataDir            string
	ListenAddr         string
	PidFile            string
	SecureCookies      bool
	DisableDataplane   bool
	TrustedProxyCIDR   string
	TrustedProxyHeader string
	Logger             *slog.Logger

	// OnReady is optionally invoked after the HTTP listener is bound and serving,
	// receiving the actual bound network address (useful when ListenAddr uses ":0").
	OnReady func(addr string)
}

func normalizeOptions(opts Options) Options {
	if opts.Version == "" {
		opts.Version = "dev"
	}
	if opts.DataDir == "" {
		opts.DataDir = "./data"
	}
	if opts.ListenAddr == "" {
		opts.ListenAddr = "127.0.0.1:8080"
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	return opts
}

type fatalErrSink struct {
	ch chan error
}

func newFatalErrSink() *fatalErrSink {
	return &fatalErrSink{ch: make(chan error, 1)}
}

func (s *fatalErrSink) Send(err error) {
	if err == nil {
		return
	}
	select {
	case s.ch <- err:
	default:
	}
}

func (s *fatalErrSink) Err() error {
	select {
	case err := <-s.ch:
		return err
	default:
		return nil
	}
}

// AppOptions constructs the complete Uber fx option graph for the Shepherd daemon.
func AppOptions(opts Options) fx.Option {
	opts = normalizeOptions(opts)
	return fx.Options(
		fx.Supply(opts),
		fx.Provide(newFatalErrSink),
		fx.WithLogger(func(l *slog.Logger) fxevent.Logger {
			sl := &fxevent.SlogLogger{Logger: l}
			sl.UseLogLevel(slog.LevelDebug)
			return sl
		}),
		coreModule,
		dataplaneModule,
		telemetryModule,
		httpModule,
	)
}

// Run starts the Shepherd daemon via Uber fx and blocks until ctx is canceled,
// an upgrade drain exits the process, or the HTTP server fails fatally.
func Run(ctx context.Context, opts Options) error {
	var fatal *fatalErrSink
	app := fx.New(
		AppOptions(opts),
		fx.Populate(&fatal),
	)
	if err := app.Err(); err != nil {
		return err
	}

	startCtx, startCancel := context.WithTimeout(ctx, 30*time.Second)
	defer startCancel()
	if err := app.Start(startCtx); err != nil {
		return err
	}

	var runErr error
	select {
	case <-ctx.Done():
	case err := <-fatal.ch:
		runErr = err
	case <-app.Wait():
		runErr = fatal.Err()
	}

	stopCtx, stopCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer stopCancel()
	stopErr := app.Stop(stopCtx)
	if runErr != nil {
		return runErr
	}
	return stopErr
}
