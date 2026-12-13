// Package boundary holds tests that guard the package import rules in
// CLAUDE.md: only internal/respond has network access, and only
// internal/graph imports graphdb.
package boundary

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

const (
	fiachPrefix   = "github.com/oit-cyber/fiach/"
	respondPkg    = fiachPrefix + "internal/respond"
	graphPkg      = fiachPrefix + "internal/graph"
	graphdbPrefix = "github.com/dd0wney/graphdb"
)

var networkPkgs = map[string]bool{"net": true, "net/http": true, "net/url": true}

// importLines runs go list from the repo root. Each line is a package path
// followed by its direct imports.
func importLines(t *testing.T) []string {
	t.Helper()
	cmd := exec.Command("go", "list", "-mod=vendor", "-deps",
		"-f", `{{.ImportPath}} {{join .Imports " "}}`, "./...")
	cmd.Dir = "../.."
	out, err := cmd.Output()
	if err != nil {
		var stderr []byte
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			stderr = ee.Stderr
		}
		t.Fatalf("go list failed: %v: %s", err, stderr)
	}
	return strings.Split(strings.TrimSpace(string(out)), "\n")
}

// violations checks go list lines. Each line is "pkg import import ...".
// Only Fiach packages are judged: a dependency may import net on its own.
func violations(lines []string, allowed func(pkg, imp string) bool) []string {
	var bad []string
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) == 0 || !strings.HasPrefix(fields[0], fiachPrefix) {
			continue
		}
		pkg := fields[0]
		for _, imp := range fields[1:] {
			if !allowed(pkg, imp) {
				bad = append(bad, fmt.Sprintf("%s imports %s", pkg, imp))
			}
		}
	}
	return bad
}

func networkAllowed(pkg, imp string) bool {
	return !networkPkgs[imp] || pkg == respondPkg
}

func graphdbAllowed(pkg, imp string) bool {
	isGraphdb := imp == graphdbPrefix || strings.HasPrefix(imp, graphdbPrefix+"/")
	return !isGraphdb || pkg == graphPkg
}

func TestImports_NetworkOnlyInRespond(t *testing.T) {
	if bad := violations(importLines(t), networkAllowed); len(bad) > 0 {
		t.Fatalf("network import outside internal/respond:\n%s", strings.Join(bad, "\n"))
	}
}

func TestImports_GraphdbOnlyInGraph(t *testing.T) {
	if bad := violations(importLines(t), graphdbAllowed); len(bad) > 0 {
		t.Fatalf("graphdb import outside internal/graph:\n%s", strings.Join(bad, "\n"))
	}
}

// Positive control: the checks must be able to fail.
func TestImports_GuardSeesAViolation(t *testing.T) {
	net := violations([]string{fiachPrefix + "internal/policy fmt net/http"}, networkAllowed)
	gdb := violations([]string{fiachPrefix + "internal/policy fmt " + graphdbPrefix + "/pkg/storage"}, graphdbAllowed)
	if len(net) != 1 || len(gdb) != 1 {
		t.Fatalf("want one violation each, got network=%v graphdb=%v", net, gdb)
	}
	ok := violations([]string{
		respondPkg + " net/http",
		graphPkg + " " + graphdbPrefix + "/pkg/storage",
	}, func(p, i string) bool { return networkAllowed(p, i) && graphdbAllowed(p, i) })
	if len(ok) != 0 {
		t.Fatalf("allowed packages flagged: %v", ok)
	}
}
