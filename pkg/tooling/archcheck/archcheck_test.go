package archcheck

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

const modulePrefix = "github.com/elee1766/shepherd/"

type boundaryRule struct {
	ownerPrefix string
	allow       func(imp string) bool
	reason      string
}

func TestImportBoundaries(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	rules := []boundaryRule{
		{
			ownerPrefix: "pkg/model",
			allow:       func(imp string) bool { return false },
			reason:      "pkg/model must remain pure domain types with zero internal imports",
		},
		{
			ownerPrefix: "pkg/support/bus",
			allow:       func(imp string) bool { return false },
			reason:      "pkg/support/bus must not import other internal packages",
		},
		{
			ownerPrefix: "pkg/storage/",
			allow: func(imp string) bool {
				return imp == "pkg/model" || strings.HasPrefix(imp, "pkg/storage/")
			},
			reason: "pkg/storage/* may only depend on pkg/model and sibling storage packages",
		},
		{
			ownerPrefix: "pkg/dataplane/",
			allow: func(imp string) bool {
				return !strings.HasPrefix(imp, "pkg/transport/") && imp != "pkg/control/daemon"
			},
			reason: "pkg/dataplane/* must never depend on transport adapters or daemon composition",
		},
		{
			ownerPrefix: "pkg/control/",
			allow: func(imp string) bool {
				return !strings.HasPrefix(imp, "pkg/transport/") && imp != "pkg/control/daemon"
			},
			reason: "pkg/control/* services must not import transport adapters or pkg/control/daemon",
		},
		{
			ownerPrefix: "pkg/transport/api",
			allow: func(imp string) bool {
				return imp != "pkg/control/daemon" && !strings.HasPrefix(imp, "pkg/transport/cli")
			},
			reason: "pkg/transport/api must not import daemon composition or CLI",
		},
		{
			ownerPrefix: "pkg/transport/cli",
			allow: func(imp string) bool {
				return imp != "pkg/control/daemon" &&
					!strings.HasPrefix(imp, "pkg/dataplane/") &&
					!strings.HasPrefix(imp, "pkg/storage/")
			},
			reason: "pkg/transport/cli must not import daemon, dataplane, or storage (wired only in cmd/shepherd)",
		},
	}

	fset := token.NewFileSet()
	pkgRoot := filepath.Join(repoRoot, "pkg")
	err = filepath.WalkDir(pkgRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if d.Name() == "testdata" || d.Name() == "migrations" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}

		relDir, err := filepath.Rel(repoRoot, filepath.Dir(path))
		if err != nil {
			return err
		}
		relDir = filepath.ToSlash(relDir)

		// pkg/control/daemon is the fx composition root and is allowed to wire all layers.
		if relDir == "pkg/control/daemon" {
			return nil
		}

		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			t.Errorf("parse %s: %v", path, err)
			return nil
		}

		for _, impSpec := range f.Imports {
			raw := strings.Trim(impSpec.Path.Value, `"`)
			if !strings.HasPrefix(raw, modulePrefix) {
				continue
			}
			target := strings.TrimPrefix(raw, modulePrefix)
			for _, rule := range rules {
				matchesOwner := relDir == strings.TrimSuffix(rule.ownerPrefix, "/") ||
					strings.HasPrefix(relDir+"/", rule.ownerPrefix)
				if !matchesOwner {
					continue
				}
				if !rule.allow(target) {
					t.Errorf("forbidden import in %s (%s -> %s): %s", filepath.ToSlash(path), relDir, target, rule.reason)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk pkg: %v", err)
	}
}
