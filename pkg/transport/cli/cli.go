package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/alecthomas/kong"
	"github.com/goccy/go-yaml"

	"github.com/elee1766/shepherd/pkg/control/registry"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/transport/api"
)

// ServeOptions carries daemon configuration parsed by the `serve` command.
type ServeOptions struct {
	Version            string
	DataDir            string
	ListenAddr         string
	PidFile            string
	SecureCookies      bool
	DisableDataplane   bool
	TrustedProxyCIDR   string
	TrustedProxyHeader string
	Logger             *slog.Logger
}

// RunServe executes the Shepherd daemon with the parsed serve options.
type RunServe func(ctx context.Context, opts ServeOptions) error

type runtimeContext struct {
	version  string
	runServe RunServe
	stdout   io.Writer
	stderr   io.Writer
}

type rootCLI struct {
	Serve     serveCmd     `cmd:"" help:"Start the Shepherd unified appliance daemon."`
	Validate  validateCmd  `cmd:"" help:"Validate a declarative YAML/JSON state file locally."`
	Export    exportCmd    `cmd:"" help:"Export current desired state from a running Shepherd server."`
	Diff      diffCmd      `cmd:"" help:"Show declarative plan/diff against a running server."`
	Apply     applyCmd     `cmd:"" help:"Apply a declarative state file to a running server."`
	Upgrade   upgradeCmd   `cmd:"" help:"Trigger zero-downtime graceful upgrade on a running server."`
	Backup    backupCmd    `cmd:"" help:"Download an online SQLite backup of config.db from a running server."`
	Proposals proposalsCmd `cmd:"" help:"List, approve, or reject agent proposals."`
	Flags     flagsCmd     `cmd:"" help:"List, create, or resolve data quality flags."`
	OpenAPI   openAPICmd   `cmd:"" name:"openapi" help:"Print the OpenAPI 3.1 specification (JSON or YAML)."`
	Status    statusCmd    `cmd:"" help:"Query health and revision status of a running server."`
	Version   versionCmd   `cmd:"" help:"Print version."`
}

type serverFlags struct {
	Server string `name:"server" env:"SHEPHERD_URL" default:"http://127.0.0.1:8080" help:"Shepherd server URL."`
	Token  string `name:"token" env:"SHEPHERD_TOKEN" help:"API bearer token."`
}

type serveCmd struct {
	DataDir            string `name:"data-dir" env:"SHEPHERD_DATA_DIR" default:"./data" help:"Directory for SQLite databases and caches."`
	Listen             string `name:"listen" env:"SHEPHERD_LISTEN" default:"127.0.0.1:8080" help:"HTTP API & Web UI listen address."`
	PidFile            string `name:"pidfile" env:"SHEPHERD_PIDFILE" help:"Optional path to PID file updated atomically across zero-downtime upgrades."`
	SecureCookies      bool   `name:"secure-cookies" help:"Set Secure flag on session cookies."`
	NoDataplane        bool   `name:"no-dataplane" help:"Disable binding low-level DNS/DHCP/RA network sockets (for API/UI-only or shadow mode)."`
	TrustedProxy       string `name:"trusted-proxy" env:"SHEPHERD_TRUSTED_PROXY" help:"Comma-separated trusted proxy CIDRs (e.g. 127.0.0.1/8)."`
	TrustedProxyHeader string `name:"trusted-proxy-header" env:"SHEPHERD_TRUSTED_PROXY_HEADER" help:"Header for trusted proxy auth (e.g. X-Forwarded-User)."`
}

func (c *serveCmd) Run(r *runtimeContext) error {
	if r.runServe == nil {
		return errors.New("serve runner is not configured")
	}
	logger := slog.New(slog.NewTextHandler(r.stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	return r.runServe(ctx, ServeOptions{
		Version:            r.version,
		DataDir:            c.DataDir,
		ListenAddr:         c.Listen,
		PidFile:            c.PidFile,
		SecureCookies:      c.SecureCookies,
		DisableDataplane:   c.NoDataplane,
		TrustedProxyCIDR:   c.TrustedProxy,
		TrustedProxyHeader: c.TrustedProxyHeader,
		Logger:             logger,
	})
}

type validateCmd struct {
	File string `name:"file" short:"f" required:"" help:"State file (YAML or JSON)."`
}

func (c *validateCmd) Run(r *runtimeContext) error {
	st, err := readStateFile(c.File)
	if err != nil {
		return err
	}
	if errs := registry.NormalizeAndValidate(st); len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintf(r.stderr, "  - %s\n", e.Error())
		}
		return fmt.Errorf("validation failed with %d error(s)", len(errs))
	}
	fmt.Fprintf(r.stdout, "valid (%d networks, %d groups, %d devices, %d custom DNS records, %d blocklists)\n",
		len(st.Networks), len(st.Groups), len(st.Devices), len(st.DNS.CustomRecords), len(st.DNS.Blocklists))
	return nil
}

type exportCmd struct {
	serverFlags
	Format string `name:"format" default:"yaml" help:"Output format: yaml or json."`
}

func (c *exportCmd) Run(r *runtimeContext) error {
	body, err := apiRequest("GET", strings.TrimRight(c.Server, "/")+"/api/v1/state?format="+url.QueryEscape(c.Format), c.Token, "", nil)
	if err != nil {
		return err
	}
	_, err = r.stdout.Write(body)
	return err
}

type diffCmd struct {
	serverFlags
	File string `name:"file" short:"f" required:"" help:"State file (YAML or JSON)."`
}

func (c *diffCmd) Run(r *runtimeContext) error {
	raw, err := os.ReadFile(c.File)
	if err != nil {
		return err
	}
	resp, err := apiRequest("POST", strings.TrimRight(c.Server, "/")+"/api/v1/state/plan", c.Token, contentTypeForFile(c.File), raw)
	if err != nil {
		return err
	}
	printPrettyJSON(r.stdout, resp)
	return nil
}

type applyCmd struct {
	serverFlags
	File string `name:"file" short:"f" required:"" help:"State file (YAML or JSON)."`
}

func (c *applyCmd) Run(r *runtimeContext) error {
	raw, err := os.ReadFile(c.File)
	if err != nil {
		return err
	}
	resp, err := apiRequest("PUT", strings.TrimRight(c.Server, "/")+"/api/v1/state", c.Token, contentTypeForFile(c.File), raw)
	if err != nil {
		return err
	}
	printPrettyJSON(r.stdout, resp)
	return nil
}

type upgradeCmd struct {
	serverFlags
	Binary string `name:"binary" help:"Optional path to replacement shepherd binary."`
}

func (c *upgradeCmd) Run(r *runtimeContext) error {
	body, _ := json.Marshal(map[string]string{"binary_path": c.Binary})
	resp, err := apiRequest("POST", strings.TrimRight(c.Server, "/")+"/api/v1/system/upgrade", c.Token, "application/json", body)
	if err != nil {
		return err
	}
	fmt.Fprintln(r.stdout, string(resp))
	return nil
}

type backupCmd struct {
	serverFlags
	Output string `name:"output" short:"o" default:"shepherd-config-backup.db" help:"Destination SQLite backup path."`
}

func (c *backupCmd) Run(r *runtimeContext) error {
	raw, err := apiRequest("GET", strings.TrimRight(c.Server, "/")+"/api/v1/system/backup", c.Token, "", nil)
	if err != nil {
		return err
	}
	if err := os.WriteFile(c.Output, raw, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(r.stdout, "saved config backup (%d bytes) to %s\n", len(raw), c.Output)
	return nil
}

type proposalsCmd struct {
	List    proposalsListCmd    `cmd:"" help:"List agent proposals."`
	Approve proposalsApproveCmd `cmd:"" help:"Approve a proposal by ID."`
	Reject  proposalsRejectCmd  `cmd:"" help:"Reject a proposal by ID."`
}

type proposalsListCmd struct {
	serverFlags
	Status string `name:"status" help:"Filter by status (active|pending|validated|invalid|conflicted|applied|rejected)."`
	Kind   string `name:"kind" help:"Filter by proposal kind."`
	Limit  int    `name:"limit" help:"Maximum number of proposals to return."`
}

func (c *proposalsListCmd) Run(r *runtimeContext) error {
	q := url.Values{}
	if c.Status != "" {
		q.Set("status", c.Status)
	}
	if c.Kind != "" {
		q.Set("kind", c.Kind)
	}
	if c.Limit > 0 {
		q.Set("limit", strconv.Itoa(c.Limit))
	}
	endpoint := strings.TrimRight(c.Server, "/") + "/api/v1/proposals"
	if enc := q.Encode(); enc != "" {
		endpoint += "?" + enc
	}
	resp, err := apiRequest("GET", endpoint, c.Token, "", nil)
	if err != nil {
		return err
	}
	printPrettyJSON(r.stdout, resp)
	return nil
}

type proposalsApproveCmd struct {
	serverFlags
	ID   string `arg:"" required:"" help:"Proposal ID."`
	Note string `name:"note" help:"Optional review note."`
}

func (c *proposalsApproveCmd) Run(r *runtimeContext) error {
	return reviewProposal(r.stdout, c.Server, c.Token, c.ID, "approve", c.Note)
}

type proposalsRejectCmd struct {
	serverFlags
	ID   string `arg:"" required:"" help:"Proposal ID."`
	Note string `name:"note" help:"Optional review note."`
}

func (c *proposalsRejectCmd) Run(r *runtimeContext) error {
	return reviewProposal(r.stdout, c.Server, c.Token, c.ID, "reject", c.Note)
}

func reviewProposal(stdout io.Writer, serverURL, token, id, action, note string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("usage: shepherd proposals %s <id> [--note \"...\"]", action)
	}
	body, _ := json.Marshal(map[string]string{"note": note})
	endpoint := strings.TrimRight(serverURL, "/") + "/api/v1/proposals/" + url.PathEscape(id) + "/" + action
	resp, err := apiRequest("POST", endpoint, token, "application/json", body)
	if err != nil {
		return err
	}
	printPrettyJSON(stdout, resp)
	return nil
}

type flagsCmd struct {
	List    flagsListCmd    `cmd:"" help:"List data quality flags."`
	Create  flagsCreateCmd  `cmd:"" help:"Create a data quality flag."`
	Resolve flagsResolveCmd `cmd:"" help:"Resolve or update a data quality flag by ID."`
}

type flagsListCmd struct {
	serverFlags
	Status string `name:"status" help:"Filter by status (active|open|in_review|resolved|dismissed)."`
	Kind   string `name:"kind" help:"Filter by target_kind."`
	ID     string `name:"id" help:"Filter by target_id."`
	Limit  int    `name:"limit" help:"Maximum number of flags to return."`
}

func (c *flagsListCmd) Run(r *runtimeContext) error {
	q := url.Values{}
	if c.Status != "" {
		q.Set("status", c.Status)
	}
	if c.Kind != "" {
		q.Set("target_kind", c.Kind)
	}
	if c.ID != "" {
		q.Set("target_id", c.ID)
	}
	if c.Limit > 0 {
		q.Set("limit", strconv.Itoa(c.Limit))
	}
	endpoint := strings.TrimRight(c.Server, "/") + "/api/v1/flags"
	if enc := q.Encode(); enc != "" {
		endpoint += "?" + enc
	}
	resp, err := apiRequest("GET", endpoint, c.Token, "", nil)
	if err != nil {
		return err
	}
	printPrettyJSON(r.stdout, resp)
	return nil
}

type flagsCreateCmd struct {
	serverFlags
	Kind   string `name:"kind" required:"" help:"Target kind (device, network, dns_record, group, infra_node, device_link, dns_config)."`
	ID     string `name:"id" required:"" help:"Target ID."`
	Reason string `name:"reason" default:"outdated" help:"Flag reason (outdated, possibly_incorrect, stale, duplicate, missing_metadata)."`
	Note   string `name:"note" help:"Explanation of what appears outdated or incorrect."`
	Field  string `name:"field" help:"Optional specific field name."`
}

func (c *flagsCreateCmd) Run(r *runtimeContext) error {
	kind := strings.TrimSpace(c.Kind)
	targetID := strings.TrimSpace(c.ID)
	if kind == "" || targetID == "" {
		return errors.New("usage: shepherd flags create --kind <target_kind> --id <target_id> --reason <reason> --note \"...\" [--field \"...\"]")
	}
	reason := strings.TrimSpace(c.Reason)
	if reason == "" {
		reason = model.FlagReasonOutdated
	}
	payload := model.DataFlag{
		TargetKind: kind,
		TargetID:   targetID,
		Field:      strings.TrimSpace(c.Field),
		Reason:     reason,
		Note:       c.Note,
	}
	body, _ := json.Marshal(payload)
	endpoint := strings.TrimRight(c.Server, "/") + "/api/v1/flags"
	resp, err := apiRequest("POST", endpoint, c.Token, "application/json", body)
	if err != nil {
		return err
	}
	printPrettyJSON(r.stdout, resp)
	return nil
}

type flagsResolveCmd struct {
	serverFlags
	ID     string `arg:"" required:"" help:"Flag ID."`
	Status string `name:"status" default:"resolved" help:"Resolution status (resolved|dismissed|open|in_review)."`
	Note   string `name:"note" help:"Optional resolution note."`
}

func (c *flagsResolveCmd) Run(r *runtimeContext) error {
	id := strings.TrimSpace(c.ID)
	if id == "" {
		return errors.New("usage: shepherd flags resolve <id> [--status resolved|dismissed] [--note \"...\"]")
	}
	status := strings.TrimSpace(c.Status)
	if status == "" {
		status = model.FlagStatusResolved
	}
	body, _ := json.Marshal(map[string]string{
		"status": status,
		"note":   c.Note,
	})
	endpoint := strings.TrimRight(c.Server, "/") + "/api/v1/flags/" + url.PathEscape(id) + "/resolve"
	resp, err := apiRequest("POST", endpoint, c.Token, "application/json", body)
	if err != nil {
		return err
	}
	printPrettyJSON(r.stdout, resp)
	return nil
}

type openAPICmd struct {
	Format string `name:"format" default:"json" help:"Output format: json or yaml."`
	Output string `name:"output" short:"o" help:"Optional output file path (defaults to stdout)."`
}

func (c *openAPICmd) Run(r *runtimeContext) error {
	srv := api.NewServer(api.Deps{
		Version: r.version,
		Logger:  slog.New(slog.DiscardHandler),
	})
	defer srv.Close()

	var (
		raw []byte
		err error
	)
	switch strings.ToLower(strings.TrimSpace(c.Format)) {
	case "json":
		raw, err = json.MarshalIndent(srv.OpenAPI(), "", "  ")
		if err == nil {
			raw = append(raw, '\n')
		}
	case "yaml", "yml":
		raw, err = srv.OpenAPI().YAML()
	default:
		return fmt.Errorf("unsupported format %q (expected json or yaml)", c.Format)
	}
	if err != nil {
		return err
	}
	if c.Output != "" {
		return os.WriteFile(c.Output, raw, 0o644)
	}
	_, err = r.stdout.Write(raw)
	return err
}

type statusCmd struct {
	Server string `name:"server" env:"SHEPHERD_URL" default:"http://127.0.0.1:8080" help:"Shepherd server URL."`
}

func (c *statusCmd) Run(r *runtimeContext) error {
	resp, err := apiRequest("GET", strings.TrimRight(c.Server, "/")+"/api/v1/health", "", "", nil)
	if err != nil {
		return err
	}
	printPrettyJSON(r.stdout, resp)
	return nil
}

type versionCmd struct{}

func (c *versionCmd) Run(r *runtimeContext) error {
	fmt.Fprintf(r.stdout, "shepherd %s\n", r.version)
	return nil
}

type kongExitSignal struct {
	code int
}

// Main parses args with Kong and executes the selected Shepherd CLI command,
// returning a process exit code.
func Main(args []string, version string, runServe RunServe) int {
	return run(args, version, runServe, os.Stdout, os.Stderr)
}

func run(args []string, version string, runServe RunServe, stdout, stderr io.Writer) (code int) {
	if version == "" {
		version = "dev"
	}
	defer func() {
		if rec := recover(); rec != nil {
			if sig, ok := rec.(kongExitSignal); ok {
				code = sig.code
				return
			}
			panic(rec)
		}
	}()

	var root rootCLI
	parser, err := kong.New(&root,
		kong.Name("shepherd"),
		kong.Description("Shepherd — Unified Router Control Plane"),
		kong.Writers(stdout, stderr),
		kong.UsageOnError(),
		kong.Exit(func(c int) {
			panic(kongExitSignal{code: c})
		}),
	)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	kctx, err := parser.Parse(args)
	if err != nil {
		parser.FatalIfErrorf(err)
		return 1
	}

	rctx := &runtimeContext{
		version:  version,
		runServe: runServe,
		stdout:   stdout,
		stderr:   stderr,
	}
	if err := kctx.Run(rctx); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func printPrettyJSON(w io.Writer, raw []byte) {
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, raw, "", "  "); err != nil {
		fmt.Fprintln(w, string(raw))
		return
	}
	fmt.Fprintln(w, pretty.String())
}

func contentTypeForFile(path string) string {
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		return "application/json"
	}
	return "application/yaml"
}

func readStateFile(path string) (*model.DesiredState, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var st model.DesiredState
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		// Unwrap optional {"revision_id": ..., "state": DesiredState} envelope from `shepherd export --format json`.
		var envelope struct {
			State json.RawMessage `json:"state"`
		}
		if err := json.Unmarshal(raw, &envelope); err == nil {
			trimmed := bytes.TrimSpace(envelope.State)
			if len(trimmed) > 0 && trimmed[0] == '{' {
				raw = trimmed
			}
		}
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

func apiRequest(method, targetURL, token, contentType string, body []byte) ([]byte, error) {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, targetURL, r)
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
