// Package boundary holds tests that guard the package import rules in
// CLAUDE.md: only internal/respond has network access, only internal/graph
// imports graphdb, and internal/policy, internal/respond and
// internal/approval never import internal/graph.
package boundary

import (
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

const (
	fiachPrefix   = "github.com/oit-cyber/fiach/"
	respondPkg    = fiachPrefix + "internal/respond"
	graphPkg      = fiachPrefix + "internal/graph"
	graphdbPrefix = "github.com/dd0wney/graphdb"
)

// testSuffix marks the line of the test imports of a package. The test files
// of one package (in-package and external) share one line.
const testSuffix = ".test"

// isNetwork says whether an import gives network code: "net", every "net/..."
// path except "net/netip" (pure address parsing, which ingest, asset and zone
// use), and "crypto/tls".
func isNetwork(imp string) bool {
	switch imp {
	case "net/netip":
		return false
	case "net", "crypto/tls":
		return true
	}
	return strings.HasPrefix(imp, "net/")
}

// importLines runs go list from the repo root. Each package gives two lines.
// The first is the package path and its direct imports. The second is the
// package path with testSuffix and the imports of its test files, in-package
// and external.
func importLines(t *testing.T) []string {
	t.Helper()
	cmd := exec.Command("go", "list", "-mod=vendor", "-deps",
		"-f", `{{.ImportPath}} {{join .Imports " "}}{{"\n"}}{{.ImportPath}}`+testSuffix+` {{join .TestImports " "}} {{join .XTestImports " "}}`, "./...")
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
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	// An empty answer would pass every check, so it fails the test.
	if !slices.ContainsFunc(lines, func(l string) bool { return strings.HasPrefix(l, fiachPrefix) }) {
		t.Fatalf("go list gave no Fiach package: %q", out)
	}
	return lines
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

// networkAllowed lets internal/respond import network code. The one other
// exception: the test files of internal/graph may import "net", because the
// no-network positive control dials an address.
func networkAllowed(pkg, imp string) bool {
	switch {
	case !isNetwork(imp):
		return true
	case pkg == respondPkg, pkg == respondPkg+testSuffix:
		return true
	}
	return pkg == graphPkg+testSuffix && imp == "net"
}

func graphdbAllowed(pkg, imp string) bool {
	isGraphdb := imp == graphdbPrefix || strings.HasPrefix(imp, graphdbPrefix+"/")
	return !isGraphdb || pkg == graphPkg || pkg == graphPkg+testSuffix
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

// TestImports_NetworkGuardCoversTheSet is a positive control for the network
// set: every kind of network import must be a violation, and the allowed
// cases must not be. No real package serves as the control, because
// internal/respond has no network import yet.
func TestImports_NetworkGuardCoversTheSet(t *testing.T) {
	bad := []string{
		fiachPrefix + "internal/policy net/http",
		fiachPrefix + "internal/policy crypto/tls",
		fiachPrefix + "internal/policy net",
		fiachPrefix + "internal/policy net/url",
		graphPkg + " net",                   // non-test code of internal/graph
		graphPkg + testSuffix + " net/http", // the graph test exception is "net" only
		fiachPrefix + "internal/policy" + testSuffix + " net",
	}
	for _, line := range bad {
		if v := violations([]string{line}, networkAllowed); len(v) != 1 {
			t.Errorf("%q: want one violation, got %v", line, v)
		}
	}
	good := []string{
		fiachPrefix + "internal/policy net/netip",
		graphPkg + testSuffix + " fmt net testing",
		respondPkg + " net/http crypto/tls",
	}
	for _, line := range good {
		if v := violations([]string{line}, networkAllowed); len(v) != 0 {
			t.Errorf("%q: want no violation, got %v", line, v)
		}
	}
}

// TestImports_ListNamesTestImports checks that the guard reads the Fiach packages:
// the real list names this package and its test imports.
func TestImports_ListNamesTestImports(t *testing.T) {
	var seen bool
	for _, line := range importLines(t) {
		if strings.HasPrefix(line, fiachPrefix+"internal/boundary"+testSuffix+" ") && strings.Contains(line, " testing") {
			seen = true
		}
	}
	if !seen {
		t.Fatal("the import list has no test line for internal/boundary")
	}
}

// noGraphPkgs never import internal/graph, directly or through another
// package, in their code or their tests.
var noGraphPkgs = []string{"internal/policy", "internal/respond", "internal/approval"}

func TestImports_NoGraphInPolicyRespondApproval(t *testing.T) {
	deps := depsByPackage(t)
	for _, pkg := range noGraphPkgs {
		if bad := graphDeps(pkg, deps[pkg]); len(bad) > 0 {
			t.Errorf("%s depends on internal/graph: %q", pkg, bad)
		}
	}
	// Positive control on real code: cmd/fiach imports internal/graph, so the
	// same list and check report it.
	if bad := graphDeps("cmd/fiach", deps["cmd/fiach"]); len(bad) == 0 {
		t.Error("control: the check does not see internal/graph in the deps of cmd/fiach")
	}
	// Positive control on crafted lines: a direct and a test-only dependency
	// are each caught, and a package that only shares the prefix is not.
	crafted := []string{
		fiachPrefix + "internal/policy",
		graphPkg,
		graphPkg, "[" + fiachPrefix + "internal/policy.test]",
		graphPkg + "x",
	}
	if bad := graphDeps("internal/policy", crafted); len(bad) != 2 {
		t.Errorf("control: crafted lines gave %q, want two", bad)
	}
}

// depsByPackage runs go list -test from the repo root for the three
// packages and for cmd/fiach (the control), and returns every dependency of
// each, its tests included. go list gives one line for the package, one for
// its test copy and one for its test binary. A test copy in Deps has the
// form "path [pkg.test]", which splits into "path" and "[pkg.test]".
func depsByPackage(t *testing.T) map[string][]string {
	t.Helper()
	cmd := exec.Command("go", "list", "-mod=vendor", "-test", "-f", "{{.ImportPath}}|{{join .Deps \" \"}}",
		"./internal/policy", "./internal/respond", "./internal/approval", "./cmd/fiach")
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
	deps := map[string][]string{}
	for line := range strings.Lines(string(out)) {
		path, list, ok := strings.Cut(strings.TrimSpace(line), "|")
		if !ok {
			t.Fatalf("go list gave a line with no separator: %q", line)
		}
		for _, pkg := range append(slices.Clone(noGraphPkgs), "cmd/fiach") {
			full := fiachPrefix + pkg
			if path == full || path == full+".test" || strings.HasPrefix(path, full+" [") {
				deps[pkg] = append(deps[pkg], strings.Fields(list)...)
			}
		}
	}
	// An empty answer would pass the check, so each package must have deps.
	for _, pkg := range append(slices.Clone(noGraphPkgs), "cmd/fiach") {
		if len(deps[pkg]) == 0 {
			t.Fatalf("go list gave no dependency for %s: %q", pkg, out)
		}
	}
	return deps
}

// graphDeps returns the dependencies that are internal/graph, as the
// package or as a test-only copy of it.
func graphDeps(pkg string, deps []string) []string {
	var bad []string
	for _, d := range deps {
		if d == graphPkg {
			bad = append(bad, pkg+" needs "+d)
		}
	}
	return bad
}
