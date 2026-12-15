package main

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"
)

const mod = "github.com/oit-cyber/fiach/"

func ev(action, pkg, test, output string) string {
	s := `{"Action":"` + action + `","Package":"` + mod + pkg + `"`
	if test != "" {
		s += `,"Test":"` + test + `"`
	}
	if output != "" {
		s += `,"Output":` + quoteJSON(output)
	}
	return s + "}\n"
}

func quoteJSON(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s) + `"`
}

func k(pkg, test string) Key { return Key{Package: pkg, Test: test} }

func TestLoadList(t *testing.T) {
	in := "# permitted skips\ninternal/graph\tTestA\tchild only\ntools/skipgate\tTestB/sub\tgenerator\n"
	got, err := LoadList("skips.tsv", strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := map[Key]string{k("internal/graph", "TestA"): "child only", k("tools/skipgate", "TestB/sub"): "generator"}
	if len(got) != len(want) || got[k("internal/graph", "TestA")] != "child only" || got[k("tools/skipgate", "TestB/sub")] != "generator" {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestLoadList_Rejects(t *testing.T) {
	for name, in := range map[string]string{
		"two fields":     "internal/graph\tTestA\n",
		"empty reason":   "internal/graph\tTestA\t\n",
		"empty test":     "internal/graph\t\twhy\n",
		"duplicate key":  "internal/graph\tTestA\tone\ninternal/graph\tTestA\ttwo\n",
		"module prefix":  "github.com/oit-cyber/fiach/internal/graph\tTestA\twhy\n",
		"space in path":  "internal/gr aph\tTestA\twhy\n",
		"test not Test":  "internal/graph\tFuzzA\twhy\n",
		"four fields":    "internal/graph\tTestA\twhy\textra\n",
		"leading slash":  "/internal/graph\tTestA\twhy\n",
		"dot dot in pkg": "internal/../graph\tTestA\twhy\n",
	} {
		_, err := LoadList("skips.tsv", strings.NewReader(in))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		// The error names the file and the line, not the input bytes.
		if !strings.Contains(err.Error(), "skips.tsv") || !strings.Contains(err.Error(), "line ") {
			t.Errorf("%s: error does not name the file and line: %v", name, err)
		}
		if strings.Contains(err.Error(), "TestA") {
			t.Errorf("%s: error echoes the input: %v", name, err)
		}
	}
}

func TestReadEvents(t *testing.T) {
	in := ev("run", "internal/graph", "TestA", "") +
		ev("pass", "internal/graph", "TestA", "") +
		ev("skip", "internal/graph", "TestB/sub", "") +
		ev("output", "internal/plan", "TestC", "    boom\n") +
		ev("fail", "internal/plan", "TestC", "") +
		ev("skip", "internal/empty", "", "") + // a package with no tests
		ev("pass", "internal/graph", "", "")
	res, err := ReadEvents(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Passed[k("internal/graph", "TestA")] || !res.Skipped[k("internal/graph", "TestB/sub")] || !res.Failed[k("internal/plan", "TestC")] {
		t.Fatalf("results: %+v", res)
	}
	if len(res.Skipped) != 1 {
		t.Errorf("the package event counted as a skip: %v", res.Skipped)
	}
	if got := res.Output[k("internal/plan", "TestC")]; !slices.Equal(got, []string{"    boom\n"}) {
		t.Errorf("output %q", got)
	}
}

func TestReadEvents_Rejects(t *testing.T) {
	for name, in := range map[string]string{
		"not json":           "not json\n",
		"array":              "[1]\n",
		"no action":          `{"Package":"` + mod + `internal/graph","Test":"TestA"}` + "\n",
		"other module":       `{"Action":"pass","Package":"example.com/x","Test":"TestA"}` + "\n",
		"long line":          `{"Action":"output","Output":"` + strings.Repeat("a", 1<<20) + `"}` + "\n",
		"empty":              "",
		"only package event": ev("pass", "internal/graph", "", ""),
		// A good result first, so the "no test result" rule cannot refuse the
		// input in place of the rule under test.
		"not json after a result": ev("pass", "internal/graph", "TestA", "") + "not json\n",
		"array after a result":    ev("pass", "internal/graph", "TestA", "") + "[1]\n",
	} {
		if _, err := ReadEvents(strings.NewReader(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func results(t *testing.T, events string) Result {
	t.Helper()
	res, err := ReadEvents(strings.NewReader(events))
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// Positive control for the whole gate: an unplanned skip is a violation.
func TestCheck_UnlistedSkipFails(t *testing.T) {
	res := results(t, ev("skip", "internal/graph", "TestNoNet", ""))
	got := Check(res, nil, nil)
	if len(got) != 1 || !strings.Contains(got[0], "internal/graph") || !strings.Contains(got[0], "TestNoNet") {
		t.Fatalf("got %q", got)
	}
}

func TestCheck_ListedSkipPasses(t *testing.T) {
	res := results(t, ev("skip", "internal/graph", "TestNoNet", ""))
	if got := Check(res, map[Key]string{k("internal/graph", "TestNoNet"): "why"}, nil); len(got) != 0 {
		t.Fatalf("got %q", got)
	}
}

func TestCheck_StaleSkipEntryFails(t *testing.T) {
	skips := map[Key]string{k("internal/graph", "TestA"): "why", k("internal/graph", "TestGone"): "why"}
	res := results(t, ev("pass", "internal/graph", "TestA", ""))
	got := Check(res, skips, nil)
	if len(got) != 2 {
		t.Fatalf("want a stale violation for the passed and the absent entry, got %q", got)
	}
}

func TestCheck_RequiredMustPass(t *testing.T) {
	required := map[Key]string{
		k("internal/graph", "TestSkipped"): "proof",
		k("internal/graph", "TestAbsent"):  "proof",
		k("internal/graph", "TestFailed"):  "proof",
		k("internal/graph", "TestPassed"):  "proof",
	}
	skips := map[Key]string{k("internal/graph", "TestSkipped"): "listed, but required wins"}
	res := results(t, ev("skip", "internal/graph", "TestSkipped", "")+
		ev("fail", "internal/graph", "TestFailed", "")+
		ev("pass", "internal/graph", "TestPassed", ""))
	got := Check(res, skips, required)
	for _, name := range []string{"TestSkipped", "TestAbsent", "TestFailed"} {
		if !slices.ContainsFunc(got, func(v string) bool { return strings.Contains(v, name) }) {
			t.Errorf("no violation for %s: %q", name, got)
		}
	}
	if slices.ContainsFunc(got, func(v string) bool { return strings.Contains(v, "TestPassed") }) {
		t.Errorf("a passed required test is a violation: %q", got)
	}
}

func TestCheck_SubtestKeyIsFullName(t *testing.T) {
	res := results(t, ev("skip", "internal/graph", "TestX/case", ""))
	if got := Check(res, map[Key]string{k("internal/graph", "TestX"): "why"}, nil); len(got) == 0 {
		t.Fatal("a subtest skip passed under its parent's entry")
	}
}

func TestLists_AreValid(t *testing.T) {
	for _, name := range []string{"skips.tsv", "required.tsv"} {
		data, err := os.ReadFile(name) //nolint:gosec // G304: a fixed list file name.
		if err != nil {
			t.Fatal(err)
		}
		m, err := LoadList(name, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		if len(m) == 0 {
			t.Errorf("%s is empty", name)
		}
	}
}

// Real shapes from go 1.27: a build failure is keyed by ImportPath and has no
// Test; a timed-out test has output but no final action, and only its package
// gets a fail event.
const (
	buildFailure = `{"Action":"build-output","ImportPath":"` + mod + `internal/b [` + mod + `internal/b.test]","Output":"internal/b/b.go:3:23: cannot use \"x\" as int\n"}` + "\n" +
		`{"Action":"build-fail","ImportPath":"` + mod + `internal/b [` + mod + `internal/b.test]"}` + "\n" +
		`{"Action":"output","Package":"` + mod + `internal/b","Output":"FAIL\t` + mod + `internal/b [build failed]\n"}` + "\n" +
		`{"Action":"fail","Package":"` + mod + `internal/b"}` + "\n"
	timeout = `{"Action":"run","Package":"` + mod + `internal/t","Test":"TestSlow"}` + "\n" +
		`{"Action":"output","Package":"` + mod + `internal/t","Test":"TestSlow","Output":"panic: test timed out after 1s\n"}` + "\n" +
		`{"Action":"output","Package":"` + mod + `internal/t","Output":"FAIL\t` + mod + `internal/t\t1.004s\n"}` + "\n" +
		`{"Action":"fail","Package":"` + mod + `internal/t"}` + "\n"
)

func TestReadEvents_PackageFailure(t *testing.T) {
	res, err := ReadEvents(strings.NewReader(ev("pass", "internal/graph", "TestA", "") + buildFailure + timeout))
	if err != nil {
		t.Fatal(err)
	}
	build := "internal/b [" + mod + "internal/b.test]"
	if !res.FailedPackages[build] || !res.FailedPackages["internal/t"] || !res.FailedPackages["internal/b"] {
		t.Fatalf("failed packages %v", res.FailedPackages)
	}
	if got := strings.Join(res.PackageOutput[build], ""); !strings.Contains(got, "cannot use") {
		t.Errorf("build output %q", got)
	}
	if res.FailedPackages["internal/graph"] {
		t.Error("a package with no fail event counted as failed")
	}
}
