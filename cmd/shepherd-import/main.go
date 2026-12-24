package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/goccy/go-yaml"
)

var version = "dev"

func main() {
	kea4Path := flag.String("kea4", "", "Path to kea-dhcp4.conf")
	kea6Path := flag.String("kea6", "", "Path to kea-dhcp6.conf")
	adguardPath := flag.String("adguard", "", "Path to AdGuardHome.yaml")
	radvdPath := flag.String("radvd", "", "Path to radvd.conf")
	outPath := flag.String("out", "", "Write resulting Shepherd declarative YAML to file (defaults to stdout)")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("shepherd-import %s\n", version)
		return
	}
	if *kea4Path == "" && *kea6Path == "" && *adguardPath == "" && *radvdPath == "" {
		fmt.Fprintln(os.Stderr, "shepherd-import: standalone migration tool for Kea DHCPv4/v6, AdGuardHome, and radvd configs")
		flag.Usage()
		os.Exit(1)
	}

	readOpt := func(path string) ([]byte, error) {
		if path == "" {
			return nil, nil
		}
		return os.ReadFile(path)
	}
	k4, err := readOpt(*kea4Path)
	if err != nil {
		fatal(err)
	}
	k6, err := readOpt(*kea6Path)
	if err != nil {
		fatal(err)
	}
	ag, err := readOpt(*adguardPath)
	if err != nil {
		fatal(err)
	}
	rv, err := readOpt(*radvdPath)
	if err != nil {
		fatal(err)
	}

	res, err := NewJellyImporter().Import(k4, k6, ag, rv)
	if err != nil {
		fatal(err)
	}

	fmt.Fprintf(os.Stderr, "Imported: %d networks, %d devices (%d reservations), %d blocklists, %d user rules, %d upstreams, %d custom records\n",
		res.Stats.Networks, res.Stats.Devices, res.Stats.Reservations,
		res.Stats.Blocklists, res.Stats.UserRules, res.Stats.Upstreams, res.Stats.CustomRecords)
	if len(res.Conflicts) > 0 {
		fmt.Fprintf(os.Stderr, "\nDetected %d conflict(s) / drift:\n", len(res.Conflicts))
		for _, c := range res.Conflicts {
			fmt.Fprintf(os.Stderr, "  [%s] %s (%s): %s=%s vs %s=%s -> %s\n",
				strings.ToUpper(c.Severity), c.Key, c.Kind, c.SourceA, c.ValueA, c.SourceB, c.ValueB, c.Resolution)
		}
	}
	if len(res.Warnings) > 0 {
		fmt.Fprintf(os.Stderr, "\nWarnings (%d):\n", len(res.Warnings))
		for _, w := range res.Warnings {
			fmt.Fprintf(os.Stderr, "  - %s\n", w)
		}
	}

	yamlBytes, err := yaml.Marshal(res.State)
	if err != nil {
		fatal(err)
	}
	if *outPath != "" {
		if err := os.WriteFile(*outPath, yamlBytes, 0o640); err != nil {
			fatal(err)
		}
		return
	}
	if _, err := os.Stdout.Write(yamlBytes); err != nil {
		fatal(err)
	}
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "error: %v\n", err)
	os.Exit(1)
}
