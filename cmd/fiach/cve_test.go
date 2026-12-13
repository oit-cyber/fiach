package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	cveCommit = "0123456789abcdef0123456789abcdef01234567"
	cveDate   = "2026-12-01T10:20:30Z"
)

func cveArgs(out string) []string {
	return []string{"cve", "build", "-cvelist", "../../internal/cve/testdata/cvelist",
		"-out", out, "-commit", cveCommit, "-date", cveDate}
}

func TestCVEBuild_WritesBundle(t *testing.T) {
	out := filepath.Join(t.TempDir(), "cve.jsonl.gz")
	var so, se bytes.Buffer
	if code := run(cveArgs(out), &so, &se, fixedNow); code != exitClean {
		t.Fatalf("exit %d, stderr %q", code, se.String())
	}
	b := readFile(t, out)
	if len(b) < 2 || b[0] != 0x1f || b[1] != 0x8b {
		t.Fatalf("output is not gzip")
	}
	// A second run must refuse the existing file and leave it as it was.
	se.Reset()
	if code := run(cveArgs(out), &so, &se, fixedNow); code != exitError {
		t.Fatalf("existing -out: exit %d, want %d", code, exitError)
	}
	if !bytes.Equal(readFile(t, out), b) {
		t.Fatal("the refused run changed the existing file")
	}
}

func TestCVEBuild_RemovesPartialFileOnError(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "cve.jsonl.gz")
	args := cveArgs(out)
	args[len(args)-1] = "2026-12-01 10:20:30" // not RFC 3339 UTC with Z
	var so, se bytes.Buffer
	if code := run(args, &so, &se, fixedNow); code != exitError {
		t.Fatalf("exit %d, want %d", code, exitError)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("partial file remains: %v", err)
	}
	// Positive control: with a good date the same command leaves a file.
	if code := run(cveArgs(out), &so, &se, fixedNow); code != exitClean {
		t.Fatalf("control: exit %d, stderr %q", code, se.String())
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatalf("control: no file: %v", err)
	}
}

func TestCVEBuild_Usage(t *testing.T) {
	good := cveArgs("x")
	for name, args := range map[string][]string{
		"no subcommand":  {"cve"},
		"bad subcommand": {"cve", "load"},
		"extra arg":      append(append([]string{}, good...), "more"),
	} {
		var so, se bytes.Buffer
		if code := run(args, &so, &se, fixedNow); code != exitUsage {
			t.Errorf("%s: exit %d, want %d", name, code, exitUsage)
		}
	}
	// Each flag is required: drop one flag and its value at a time.
	for i := 2; i < len(good); i += 2 {
		args := append(append([]string{}, good[:i]...), good[i+2:]...)
		var so, se bytes.Buffer
		if code := run(args, &so, &se, fixedNow); code != exitUsage {
			t.Errorf("without %s: exit %d, want %d", good[i], code, exitUsage)
		}
		if !strings.Contains(se.String(), "required") {
			t.Errorf("without %s: stderr %q", good[i], se.String())
		}
	}
}
