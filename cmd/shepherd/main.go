package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/elee1766/shepherd/internal/api"
	"github.com/elee1766/shepherd/internal/auth"
	"github.com/elee1766/shepherd/internal/bus"
	sdns "github.com/elee1766/shepherd/internal/dns"
	"github.com/elee1766/shepherd/internal/model"
	"github.com/elee1766/shepherd/internal/registry"
	"github.com/elee1766/shepherd/internal/store"
)

var version = "dev"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}
	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "serve":
		err = cmdServe(args)
	case "validate":
		err = cmdValidate(args)
	case "export":
		err = cmdExport(args)
	case "diff":
		err = cmdDiff(args)
	case "apply":
		err = cmdApply(args)
	case "status":
		err = cmdStatus(args)
	case "version":
		fmt.Printf("shepherd %s\n", version)
	default:
		printUsage()
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `Shepherd — Unified Router Control Plane

Usage:
  shepherd serve [flags]      Start the Shepherd daemon
  shepherd validate -f FILE   Validate a declarative YAML/JSON state file locally
  shepherd export [flags]     Export current desired state from a running Shepherd server
  shepherd diff -f FILE       Show declarative plan/diff against a running server
  shepherd apply -f FILE      Apply a declarative state file to a running server
  shepherd status [flags]     Query health and revision status of a running server
  shepherd version            Print version`)
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	dataDir := fs.String("data-dir", envOr("SHEPHERD_DATA_DIR", "./data"), "Directory for SQLite databases")
	listenAddr := fs.String("listen", envOr("SHEPHERD_LISTEN", "127.0.0.1:8080"), "HTTP API & Web UI listen address")
	secureCookies := fs.Bool("secure-cookies", false, "Set Secure flag on session cookies")
	disableDataplane := fs.Bool("no-dataplane", false, "Disable binding low-level DNS/DHCP/RA network sockets (for UI/API-only mode)")
	trustedProxyCIDR := fs.String("trusted-proxy", envOr("SHEPHERD_TRUSTED_PROXY", ""), "Comma-separated trusted proxy CIDRs (e.g. 127.0.0.1/8)")
	trustedProxyHeader := fs.String("trusted-proxy-header", envOr("SHEPHERD_TRUSTED_PROXY_HEADER", ""), "Header for trusted proxy auth (e.g. X-Forwarded-User)")
	_ = fs.Parse(args)

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	stores, err := store.Open(ctx, *dataDir)
	if err != nil {
		return err
	}
	defer stores.Close()

	evBus := bus.New(512)
	reg, err := registry.NewManager(ctx, stores, evBus)
	if err != nil {
		return err
	}

	dnsSrv, err := sdns.NewServer(ctx, *dataDir, reg, stores, evBus, logger)
	if err != nil {
		return fmt.Errorf("init dns: %w", err)
	}
	if !*disableDataplane {
		if err := dnsSrv.Start(ctx); err != nil {
			logger.Warn("dns listeners failed to bind (continuing with API/DoH)", "err", err)
		}
	}
	defer func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		_ = dnsSrv.Stop(shutCtx)
	}()

	var proxyCIDRs []string
	if *trustedProxyCIDR != "" {
		proxyCIDRs = strings.Split(*trustedProxyCIDR, ",")
	}
	authSvc := auth.NewService(stores.Config, auth.Options{
		SecureCookies:      *secureCookies,
		TrustedProxyCIDRs:  proxyCIDRs,
		TrustedProxyHeader: *trustedProxyHeader,
	})

	apiSrv := api.NewServer(api.Deps{
		Version:  version,
		Stores:   stores,
		Registry: reg,
		Auth:     authSvc,
		Bus:      evBus,
		Logger:   logger,
		DNS:      dnsSrv,
	})
	defer apiSrv.Close()

	httpSrv := &http.Server{
		Addr:              *listenAddr,
		Handler:           apiSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("shepherd listening", "addr", *listenAddr, "data_dir", *dataDir, "version", version)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutting down shepherd")
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer shutCancel()
		return httpSrv.Shutdown(shutCtx)
	case err := <-errCh:
		return err
	}
}

func cmdValidate(args []string) error {
	fs := flag.NewFlagSet("validate", flag.ExitOnError)
	file := fs.String("f", "", "State file (YAML or JSON)")
	_ = fs.Parse(args)
	if *file == "" {
		return errors.New("-f <file> is required")
	}
	st, err := readStateFile(*file)
	if err != nil {
		return err
	}
	if errs := registry.NormalizeAndValidate(st); len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintf(os.Stderr, "  - %s\n", e.Error())
		}
		return fmt.Errorf("validation failed with %d error(s)", len(errs))
	}
	fmt.Printf("valid (%d networks, %d groups, %d devices, %d custom DNS records, %d blocklists)\n",
		len(st.Networks), len(st.Groups), len(st.Devices), len(st.DNS.CustomRecords), len(st.DNS.Blocklists))
	return nil
}

func cmdExport(args []string) error {
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	serverURL := fs.String("server", envOr("SHEPHERD_URL", "http://127.0.0.1:8080"), "Shepherd server URL")
	token := fs.String("token", envOr("SHEPHERD_TOKEN", ""), "API bearer token")
	format := fs.String("format", "yaml", "Output format: yaml or json")
	_ = fs.Parse(args)

	body, err := apiRequest("GET", strings.TrimRight(*serverURL, "/")+"/api/v1/state?format="+*format, *token, "", nil)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(body)
	return err
}

func cmdDiff(args []string) error {
	fs := flag.NewFlagSet("diff", flag.ExitOnError)
	file := fs.String("f", "", "State file (YAML or JSON)")
	serverURL := fs.String("server", envOr("SHEPHERD_URL", "http://127.0.0.1:8080"), "Shepherd server URL")
	token := fs.String("token", envOr("SHEPHERD_TOKEN", ""), "API bearer token")
	_ = fs.Parse(args)
	if *file == "" {
		return errors.New("-f <file> is required")
	}
	raw, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	ct := "application/yaml"
	if strings.HasSuffix(strings.ToLower(*file), ".json") {
		ct = "application/json"
	}
	resp, err := apiRequest("POST", strings.TrimRight(*serverURL, "/")+"/api/v1/state/plan", *token, ct, raw)
	if err != nil {
		return err
	}
	var pretty bytes.Buffer
	_ = json.Indent(&pretty, resp, "", "  ")
	fmt.Println(pretty.String())
	return nil
}

func cmdApply(args []string) error {
	fs := flag.NewFlagSet("apply", flag.ExitOnError)
	file := fs.String("f", "", "State file (YAML or JSON)")
	serverURL := fs.String("server", envOr("SHEPHERD_URL", "http://127.0.0.1:8080"), "Shepherd server URL")
	token := fs.String("token", envOr("SHEPHERD_TOKEN", ""), "API bearer token")
	_ = fs.Parse(args)
	if *file == "" {
		return errors.New("-f <file> is required")
	}
	raw, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	ct := "application/yaml"
	if strings.HasSuffix(strings.ToLower(*file), ".json") {
		ct = "application/json"
	}
	resp, err := apiRequest("PUT", strings.TrimRight(*serverURL, "/")+"/api/v1/state", *token, ct, raw)
	if err != nil {
		return err
	}
	var pretty bytes.Buffer
	_ = json.Indent(&pretty, resp, "", "  ")
	fmt.Println(pretty.String())
	return nil
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	serverURL := fs.String("server", envOr("SHEPHERD_URL", "http://127.0.0.1:8080"), "Shepherd server URL")
	_ = fs.Parse(args)
	resp, err := apiRequest("GET", strings.TrimRight(*serverURL, "/")+"/api/v1/health", "", "", nil)
	if err != nil {
		return err
	}
	var pretty bytes.Buffer
	_ = json.Indent(&pretty, resp, "", "  ")
	fmt.Println(pretty.String())
	return nil
}

func readStateFile(path string) (*model.DesiredState, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var st model.DesiredState
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		if err := json.Unmarshal(raw, &st); err != nil {
			return nil, err
		}
	} else {
		if err := yaml.Unmarshal(raw, &st); err != nil {
			return nil, err
		}
	}
	return &st, nil
}

func apiRequest(method, url, token, contentType string, body []byte) ([]byte, error) {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(out)))
	}
	return out, nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
