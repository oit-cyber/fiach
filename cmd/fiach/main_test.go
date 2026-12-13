package main

import (
	"bytes"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/oit-cyber/fiach/internal/report"
)

const (
	fixtureZip   = "../../internal/assess/testdata/collection.zip"
	fixtureInv   = "../../internal/assess/testdata/inventory.csv"
	collectorHex = "c0ffee0000000000000000000000000000000000000000000000000000000000"
)

var fixedNow = func() time.Time { return time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC) }

// assessArgs gives a valid assess command line, with out as the report dir.
func assessArgs(t *testing.T, out string) []string {
	t.Helper()
	return []string{"assess",
		"-zip", fixtureZip, "-asset-id", "WS-OFF-17", "-inventory", fixtureInv,
		"-collector-sha256", collectorHex, "-evidence", filepath.Join(t.TempDir(), "store"), "-out", out}
}

// readFile reads a file that the test itself names.
func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // G304: a path the test builds.
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func runCLI(args []string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr, fixedNow)
	return code, stdout.String(), stderr.String()
}

func TestAssess_WritesBothReports(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	code, stdout, stderr := runCLI(assessArgs(t, out))
	// The fixture has two findings: a person must read the report.
	if code != exitAttention {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	if !strings.Contains(stdout, "2 findings.") {
		t.Fatalf("stdout = %q", stdout)
	}
	js := readFile(t, filepath.Join(out, "report.json"))
	var r report.Report
	if err := json.Unmarshal(js, &r); err != nil || r.Format != report.Format || len(r.Findings) != 2 {
		t.Fatalf("report.json: %v, %+v", err, r)
	}
	if md := readFile(t, filepath.Join(out, "report.md")); !bytes.HasPrefix(md, []byte("# Fiach assessment")) {
		t.Fatalf("report.md starts %q", md[:min(len(md), 40)])
	}
	for _, name := range []string{"report.json", "report.md"} {
		fi, err := os.Stat(filepath.Join(out, name))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: mode %v, %v", name, fi.Mode().Perm(), err)
		}
	}
}

// A second run into the same directory must not replace the first report:
// the first one may already be evidence.
func TestAssess_RefusesToOverwrite(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	if code, _, stderr := runCLI(assessArgs(t, out)); code != exitAttention {
		t.Fatalf("first run: exit %d, %s", code, stderr)
	}
	before := readFile(t, filepath.Join(out, "report.json"))
	if err := os.WriteFile(filepath.Join(out, "report.md"), []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI(assessArgs(t, out)); code != exitError {
		t.Fatalf("second run: exit %d, want %d", code, exitError)
	}
	after := readFile(t, filepath.Join(out, "report.json"))
	md := readFile(t, filepath.Join(out, "report.md"))
	if !bytes.Equal(before, after) || string(md) != "kept" {
		t.Fatal("the second run changed an existing report")
	}
}

func TestAssess_CollectorFromBinary(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "collector")
	if err := os.WriteFile(bin, []byte("collector binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := assessArgs(t, filepath.Join(t.TempDir(), "out"))
	for i, a := range args {
		if a == "-collector-sha256" {
			args[i], args[i+1] = "-collector", bin
		}
	}
	out := args[len(args)-1]
	code, _, stderr := runCLI(args)
	if code != exitAttention {
		t.Fatalf("exit %d, %s", code, stderr)
	}
	var r report.Report
	if err := json.Unmarshal(readFile(t, filepath.Join(out, "report.json")), &r); err != nil {
		t.Fatal(err)
	}
	// sha256sum of the bytes "collector binary", computed outside Go.
	if want := "945de53318c0a7811595b8b60fff69b52bc0c917671ed0a8d42cfde11849a361"; r.Collection.CollectorSHA256 != want {
		t.Fatalf("collector = %s, want %s", r.Collection.CollectorSHA256, want)
	}
}

func TestUsageErrors(t *testing.T) {
	out := t.TempDir()
	drop := func(flagName string) []string {
		var a []string
		args := assessArgs(t, out)
		for i := 0; i < len(args); i++ {
			if args[i] == flagName {
				i++
				continue
			}
			a = append(a, args[i])
		}
		return a
	}
	cases := map[string][]string{
		"no command":      {},
		"unknown command": {"contain"},
		"no zip":          drop("-zip"),
		"no asset id":     drop("-asset-id"),
		"no inventory":    drop("-inventory"),
		"no evidence":     drop("-evidence"),
		"no out":          drop("-out"),
		"no collector":    drop("-collector-sha256"),
		"both collectors": append(assessArgs(t, out), "-collector", fixtureZip),
		"bad collector":   append(drop("-collector-sha256"), "-collector-sha256", "C0FFEE"),
		"extra argument":  append(assessArgs(t, out), "extra"),
		"unknown flag":    append(assessArgs(t, out), "-force"),
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			if code, _, _ := runCLI(args); code != exitUsage {
				t.Fatalf("exit %d, want %d", code, exitUsage)
			}
		})
	}
}

func TestExitCode(t *testing.T) {
	clean := report.Report{Collection: report.Collection{Complete: true}}
	if c := exitCode(clean); c != exitClean {
		t.Fatalf("clean: %d", c)
	}
	incomplete := report.Report{}
	if c := exitCode(incomplete); c != exitAttention {
		t.Fatalf("incomplete: %d", c)
	}
	found := report.Report{Collection: report.Collection{Complete: true}, Findings: []report.Finding{{}}}
	if c := exitCode(found); c != exitAttention {
		t.Fatalf("findings: %d", c)
	}
}

func TestAssess_RefusesNoHardLinks(t *testing.T) {
	s := stubLink(t)
	s.fail = true
	out := filepath.Join(t.TempDir(), "out")
	code, _, stderr := runCLI(assessArgs(t, out))
	if code != exitError || !strings.Contains(stderr, "not FAT or exFAT") {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	if s.calls == 0 {
		t.Fatal("the probe did not run")
	}
	if _, err := os.Lstat(out); err == nil {
		t.Fatal("the report folder was made")
	}
}

// usageLacks returns each command of the usage text that takes
// -max-zip-bytes and whose line does not show it.
func usageLacks(usage string) []string {
	var out []string
	for _, cmd := range []string{"fiach assess ", "fiach plan ", "fiach graph load "} {
		found := false
		for _, line := range strings.Split(usage, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), cmd) {
				found = true
				if !strings.Contains(line, "[-max-zip-bytes N]") {
					out = append(out, cmd)
				}
			}
		}
		if !found {
			out = append(out, cmd+"(no line)")
		}
	}
	return out
}

// Each command that reads a zip into the evidence store takes
// -max-zip-bytes, and the usage text says so.
func TestUsage_ShowsMaxZipBytes(t *testing.T) {
	if lacks := usageLacks(usageText); len(lacks) != 0 {
		t.Errorf("the usage text lacks [-max-zip-bytes N] for %q", lacks)
	}
	// Positive control: a line without the flag is caught.
	if lacks := usageLacks(strings.ReplaceAll(usageText, " [-max-zip-bytes N]", "")); len(lacks) != 3 {
		t.Errorf("control: lacks = %q, want all three", lacks)
	}
}
