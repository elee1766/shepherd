package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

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
	var pretty bytes.Buffer
	_ = json.Indent(&pretty, resp, "", "  ")
	fmt.Println(pretty.String())
	return nil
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
