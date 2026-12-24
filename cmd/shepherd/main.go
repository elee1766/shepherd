package main

import (
	"context"
	"os"

	"github.com/elee1766/shepherd/pkg/control/daemon"
	"github.com/elee1766/shepherd/pkg/transport/cli"
)

var version = "dev"

func main() {
	os.Exit(cli.Main(os.Args[1:], version, runDaemon))
}

func runDaemon(ctx context.Context, opts cli.ServeOptions) error {
	return daemon.Run(ctx, daemon.Options{
		Version:            opts.Version,
		DataDir:            opts.DataDir,
		ListenAddr:         opts.ListenAddr,
		PidFile:            opts.PidFile,
		SecureCookies:      opts.SecureCookies,
		DisableDataplane:   opts.DisableDataplane,
		TrustedProxyCIDR:   opts.TrustedProxyCIDR,
		TrustedProxyHeader: opts.TrustedProxyHeader,
		Logger:             opts.Logger,
	})
}
