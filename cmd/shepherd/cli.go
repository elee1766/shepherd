package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/elee1766/shepherd/pkg/api"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/registry"
)

func cmdUpgrade(args []string) error {
	fs := flag.NewFlagSet("upgrade", flag.ExitOnError)
	serverURL := fs.String("server", envOr("SHEPHERD_URL", "http://127.0.0.1:8080"), "Shepherd server URL")
	token := fs.String("token", envOr("SHEPHERD_TOKEN", ""), "Admin API bearer token")
	binaryPath := fs.String("binary", "", "Optional path to replacement shepherd binary")
	_ = fs.Parse(args)

	body, _ := json.Marshal(map[string]string{"binary_path": *binaryPath})
	resp, err := apiRequest("POST", strings.TrimRight(*serverURL, "/")+"/api/v1/system/upgrade", *token, "application/json", body)
	if err != nil {
		return err
	}
	fmt.Println(string(resp))
	return nil
}

func cmdBackup(args []string) error {
	fs := flag.NewFlagSet("backup", flag.ExitOnError)
	serverURL := fs.String("server", envOr("SHEPHERD_URL", "http://127.0.0.1:8080"), "Shepherd server URL")
	token := fs.String("token", envOr("SHEPHERD_TOKEN", ""), "Admin API bearer token")
	outPath := fs.String("o", "shepherd-config-backup.db", "Destination SQLite backup path")
	_ = fs.Parse(args)

	raw, err := apiRequest("GET", strings.TrimRight(*serverURL, "/")+"/api/v1/system/backup", *token, "", nil)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*outPath, raw, 0o600); err != nil {
		return err
	}
	fmt.Printf("saved config backup (%d bytes) to %s\n", len(raw), *outPath)
	return nil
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
	ct := contentTypeForFile(*file)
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
	ct := contentTypeForFile(*file)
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
	printPrettyJSON(resp)
	return nil
}

func cmdOpenAPI(args []string) error {
	fs := flag.NewFlagSet("openapi", flag.ExitOnError)
	format := fs.String("format", "json", "Output format: json or yaml")
	outPath := fs.String("o", "", "Optional output file path (defaults to stdout)")
	_ = fs.Parse(args)

	srv := api.NewServer(api.Deps{Version: version})
	defer srv.Close()

	var raw []byte
	var err error
	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "json":
		raw, err = json.MarshalIndent(srv.OpenAPI(), "", "  ")
		if err == nil {
			raw = append(raw, '\n')
		}
	case "yaml", "yml":
		raw, err = srv.OpenAPI().YAML()
	default:
		return fmt.Errorf("unsupported format %q (expected json or yaml)", *format)
	}
	if err != nil {
		return err
	}
	if *outPath != "" {
		return os.WriteFile(*outPath, raw, 0o644)
	}
	_, err = os.Stdout.Write(raw)
	return err
}

func cmdProposals(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: shepherd proposals <list|approve|reject> [flags]")
	}
	sub := args[0]
	subArgs := args[1:]
	switch sub {
	case "list":
		fs := flag.NewFlagSet("proposals list", flag.ContinueOnError)
		serverURL := fs.String("server", envOr("SHEPHERD_URL", "http://127.0.0.1:8080"), "Shepherd server URL")
		token := fs.String("token", envOr("SHEPHERD_TOKEN", ""), "API bearer token")
		status := fs.String("status", "", "Filter by status (active|pending|validated|invalid|conflicted|applied|rejected)")
		kind := fs.String("kind", "", "Filter by proposal kind")
		limit := fs.Int("limit", 0, "Maximum number of proposals to return")
		if _, err := parseFlagsFlexible(fs, subArgs); err != nil {
			return err
		}
		q := url.Values{}
		if *status != "" {
			q.Set("status", *status)
		}
		if *kind != "" {
			q.Set("kind", *kind)
		}
		if *limit > 0 {
			q.Set("limit", strconv.Itoa(*limit))
		}
		endpoint := strings.TrimRight(*serverURL, "/") + "/api/v1/proposals"
		if enc := q.Encode(); enc != "" {
			endpoint += "?" + enc
		}
		resp, err := apiRequest("GET", endpoint, *token, "", nil)
		if err != nil {
			return err
		}
		printPrettyJSON(resp)
		return nil

	case "approve", "reject":
		fs := flag.NewFlagSet("proposals "+sub, flag.ContinueOnError)
		serverURL := fs.String("server", envOr("SHEPHERD_URL", "http://127.0.0.1:8080"), "Shepherd server URL")
		token := fs.String("token", envOr("SHEPHERD_TOKEN", ""), "Admin API bearer token")
		note := fs.String("note", "", "Optional review note")
		pos, err := parseFlagsFlexible(fs, subArgs)
		if err != nil {
			return err
		}
		if len(pos) < 1 || strings.TrimSpace(pos[0]) == "" {
			return fmt.Errorf("usage: shepherd proposals %s <id> [--note \"...\"]", sub)
		}
		id := strings.TrimSpace(pos[0])
		body, _ := json.Marshal(map[string]string{"note": *note})
		endpoint := strings.TrimRight(*serverURL, "/") + "/api/v1/proposals/" + url.PathEscape(id) + "/" + sub
		resp, err := apiRequest("POST", endpoint, *token, "application/json", body)
		if err != nil {
			return err
		}
		printPrettyJSON(resp)
		return nil

	default:
		return fmt.Errorf("unknown proposals subcommand %q (expected list, approve, or reject)", sub)
	}
}

func cmdFlags(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: shepherd flags <list|create|resolve> [flags]")
	}
	sub := args[0]
	subArgs := args[1:]
	switch sub {
	case "list":
		fs := flag.NewFlagSet("flags list", flag.ContinueOnError)
		serverURL := fs.String("server", envOr("SHEPHERD_URL", "http://127.0.0.1:8080"), "Shepherd server URL")
		token := fs.String("token", envOr("SHEPHERD_TOKEN", ""), "API bearer token")
		status := fs.String("status", "", "Filter by status (active|open|in_review|resolved|dismissed)")
		kind := fs.String("kind", "", "Filter by target_kind")
		targetID := fs.String("id", "", "Filter by target_id")
		limit := fs.Int("limit", 0, "Maximum number of flags to return")
		if _, err := parseFlagsFlexible(fs, subArgs); err != nil {
			return err
		}
		q := url.Values{}
		if *status != "" {
			q.Set("status", *status)
		}
		if *kind != "" {
			q.Set("target_kind", *kind)
		}
		if *targetID != "" {
			q.Set("target_id", *targetID)
		}
		if *limit > 0 {
			q.Set("limit", strconv.Itoa(*limit))
		}
		endpoint := strings.TrimRight(*serverURL, "/") + "/api/v1/flags"
		if enc := q.Encode(); enc != "" {
			endpoint += "?" + enc
		}
		resp, err := apiRequest("GET", endpoint, *token, "", nil)
		if err != nil {
			return err
		}
		printPrettyJSON(resp)
		return nil

	case "create":
		fs := flag.NewFlagSet("flags create", flag.ContinueOnError)
		serverURL := fs.String("server", envOr("SHEPHERD_URL", "http://127.0.0.1:8080"), "Shepherd server URL")
		token := fs.String("token", envOr("SHEPHERD_TOKEN", ""), "Propose or Admin API bearer token")
		kind := fs.String("kind", "", "Target kind (device, network, dns_record, group, infra_node, device_link, dns_config)")
		targetID := fs.String("id", "", "Target ID")
		reason := fs.String("reason", model.FlagReasonOutdated, "Flag reason (outdated, possibly_incorrect, stale, duplicate, missing_metadata)")
		note := fs.String("note", "", "Explanation of what appears outdated or incorrect")
		field := fs.String("field", "", "Optional specific field name")
		if _, err := parseFlagsFlexible(fs, subArgs); err != nil {
			return err
		}
		if strings.TrimSpace(*kind) == "" || strings.TrimSpace(*targetID) == "" {
			return errors.New("usage: shepherd flags create --kind <target_kind> --id <target_id> --reason <reason> --note \"...\" [--field \"...\"]")
		}
		payload := model.DataFlag{
			TargetKind: strings.TrimSpace(*kind),
			TargetID:   strings.TrimSpace(*targetID),
			Field:      strings.TrimSpace(*field),
			Reason:     strings.TrimSpace(*reason),
			Note:       *note,
		}
		body, _ := json.Marshal(payload)
		endpoint := strings.TrimRight(*serverURL, "/") + "/api/v1/flags"
		resp, err := apiRequest("POST", endpoint, *token, "application/json", body)
		if err != nil {
			return err
		}
		printPrettyJSON(resp)
		return nil

	case "resolve":
		fs := flag.NewFlagSet("flags resolve", flag.ContinueOnError)
		serverURL := fs.String("server", envOr("SHEPHERD_URL", "http://127.0.0.1:8080"), "Shepherd server URL")
		token := fs.String("token", envOr("SHEPHERD_TOKEN", ""), "Admin API bearer token")
		status := fs.String("status", model.FlagStatusResolved, "Resolution status (resolved|dismissed|open|in_review)")
		note := fs.String("note", "", "Optional resolution note")
		pos, err := parseFlagsFlexible(fs, subArgs)
		if err != nil {
			return err
		}
		if len(pos) < 1 || strings.TrimSpace(pos[0]) == "" {
			return errors.New("usage: shepherd flags resolve <id> [--status resolved|dismissed] [--note \"...\"]")
		}
		id := strings.TrimSpace(pos[0])
		body, _ := json.Marshal(map[string]string{
			"status": strings.TrimSpace(*status),
			"note":   *note,
		})
		endpoint := strings.TrimRight(*serverURL, "/") + "/api/v1/flags/" + url.PathEscape(id) + "/resolve"
		resp, err := apiRequest("POST", endpoint, *token, "application/json", body)
		if err != nil {
			return err
		}
		printPrettyJSON(resp)
		return nil

	default:
		return fmt.Errorf("unknown flags subcommand %q (expected list, create, or resolve)", sub)
	}
}

func parseFlagsFlexible(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}
		consumed := len(args) - len(rest)
		if consumed > 0 && args[consumed-1] == "--" {
			positional = append(positional, rest...)
			break
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}
	return positional, nil
}

func printPrettyJSON(raw []byte) {
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, raw, "", "  "); err != nil {
		fmt.Println(string(raw))
		return
	}
	fmt.Println(pretty.String())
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
