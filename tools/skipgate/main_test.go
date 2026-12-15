package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// lists writes a skips and a required file and returns the flags for them.
func lists(t *testing.T, skips, required string) []string {
	t.Helper()
	dir := t.TempDir()
	s, r := filepath.Join(dir, "skips.tsv"), filepath.Join(dir, "required.tsv")
	for path, body := range map[string]string{s: skips, r: required} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return []string{"-skips", s, "-required", r}
}

func TestRun(t *testing.T) {
	const req = "internal/graph\tTestA\tproof\n"
	clean := ev("pass", "internal/graph", "TestA", "")
	failed := clean + ev("output", "internal/plan", "TestC", "    plan_test.go:9: boom\n") + ev("fail", "internal/plan", "TestC", "")
	for _, tc := range []struct {
		name, required, input string
		args                  []string
		code                  int
		out                   string // must appear in stdout and stderr together
	}{
		{name: "clean", required: req, input: clean, code: 0, out: "1 passed"},
		// -json hides a failed test's output, so the gate must print it.
		{name: "failed test", required: req, input: failed, code: 1, out: "plan_test.go:9: boom"},
		{name: "unlisted skip", required: req, input: clean + ev("skip", "internal/graph", "TestB", ""), code: 1, out: "internal/graph TestB"},
		{name: "bad input", required: req, input: "not json\n", code: 1, out: "line 1"},
		{name: "bad list", required: "internal/graph\tTestA\n", input: clean, code: 1, out: "line 1"},
		// A build failure and a timeout have no failed test, so the cause is
		// only in package output and in the output of an unfinished test.
		{name: "build failure", required: req, input: clean + buildFailure, code: 1, out: "cannot use"},
		{name: "timeout", required: req, input: clean + timeout, code: 1, out: "panic: test timed out"},
		{name: "extra argument", required: req, input: clean, args: []string{"extra"}, code: 1, out: "usage"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			args := append(lists(t, "", tc.required), tc.args...)
			code := run(args, strings.NewReader(tc.input), &stdout, &stderr)
			all := stdout.String() + stderr.String()
			if code != tc.code || !strings.Contains(all, tc.out) {
				t.Errorf("exit %d, want %d; want %q in:\n%s", code, tc.code, tc.out, all)
			}
		})
	}
}
