package main

import (
	"fmt"
	"os"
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
	case "upgrade":
		err = cmdUpgrade(args)
	case "backup":
		err = cmdBackup(args)
	case "proposals":
		err = cmdProposals(args)
	case "flags":
		err = cmdFlags(args)
	case "openapi":
		err = cmdOpenAPI(args)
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
  shepherd serve [flags]      Start the Shepherd unified appliance daemon
  shepherd validate -f FILE   Validate a declarative YAML/JSON state file locally
  shepherd export [flags]     Export current desired state from a running Shepherd server
  shepherd diff -f FILE       Show declarative plan/diff against a running server
  shepherd apply -f FILE      Apply a declarative state file to a running server
  shepherd upgrade [flags]    Trigger zero-downtime graceful upgrade on a running server
  shepherd backup -o FILE     Download an online SQLite backup of config.db from a running server
  shepherd proposals <cmd>    List, approve, or reject agent proposals (list|approve|reject)
  shepherd flags <cmd>        List, create, or resolve data quality flags (list|create|resolve)
  shepherd openapi [flags]    Print the OpenAPI 3.1 specification (JSON or YAML)
  shepherd status [flags]     Query health and revision status of a running server
  shepherd version            Print version`)
}
