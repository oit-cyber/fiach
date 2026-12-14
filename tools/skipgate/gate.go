package main

import (
	"bufio"
	"cmp"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
)

// modulePrefix is stripped from go test package paths, so the lists name
// packages the way the repo tree does.
const modulePrefix = "github.com/oit-cyber/fiach/"

// maxLine bounds one go test -json line. Output lines of a test are far
// shorter; a longer line means the input is not what the gate expects.
const maxLine = 1 << 20

var (
	// pkgPattern is a module-relative package path: lower-case segments, no
	// empty, "." or ".." segment, and no module prefix.
	pkgPattern = regexp.MustCompile(`^[a-z0-9_]+(/[a-z0-9_][a-z0-9_.-]*)*$`)
	// testPattern is a top-level test name and its optional subtest path.
	testPattern = regexp.MustCompile(`^Test[A-Za-z0-9_]*(/[^\t]+)?$`)
)

// Key names one test in one package.
type Key struct{ Package, Test string }

func (k Key) String() string { return k.Package + " " + k.Test }

// LoadList reads a list of (package, test, reason) lines. Every entry needs a
// reason, so a skip or a requirement never enters the list unexplained.
// Errors name the file, the line and the rule, never the line's bytes.
func LoadList(name string, r io.Reader) (map[Key]string, error) {
	out := map[Key]string{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), maxLine)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		bad := func(rule string) error { return fmt.Errorf("%s: line %d: %s", name, n, rule) }
		f := strings.Split(line, "\t")
		switch {
		case len(f) != 3:
			return nil, bad("want three tab-separated fields")
		case !pkgPattern.MatchString(f[0]) || slices.Contains(strings.Split(f[0], "/"), ".."):
			return nil, bad("package is not a module-relative path")
		case !testPattern.MatchString(f[1]):
			return nil, bad("test is not a Test name")
		case strings.TrimSpace(f[2]) == "":
			return nil, bad("reason is empty")
		}
		key := Key{f[0], f[1]}
		if _, dup := out[key]; dup {
			return nil, bad("duplicate package and test")
		}
		out[key] = f[2]
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return out, nil
}

// Result is the outcome of each test in one go test -json run.
type Result struct {
	Passed, Skipped, Failed map[Key]bool
	// Output keeps each test's output lines, because -json hides them.
	Output map[Key][]string
	// FailedPackages and PackageOutput hold failures that no test owns: a
	// build failure (keyed by its ImportPath, which names the test binary
	// too) and a package fail event (a timeout, a TestMain exit). Without
	// them a failed run would report no cause.
	FailedPackages map[string]bool
	PackageOutput  map[string][]string
}

type event struct {
	Action  string `json:"Action"`
	Package string `json:"Package"`
	Test    string `json:"Test"`
	Output  string `json:"Output"`
	// ImportPath names the package of a build-output or build-fail event.
	ImportPath string `json:"ImportPath"`
}

// ReadEvents reads go test -json output strictly: every line is a JSON
// object with an Action, every package is in this module, and the run holds
// at least one test result. Events with no Test (package and build events)
// carry no test result and are ignored.
func ReadEvents(r io.Reader) (Result, error) {
	res := Result{
		Passed: map[Key]bool{}, Skipped: map[Key]bool{}, Failed: map[Key]bool{}, Output: map[Key][]string{},
		FailedPackages: map[string]bool{}, PackageOutput: map[string][]string{},
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxLine)
	results := 0
	for n := 1; sc.Scan(); n++ {
		var e event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return Result{}, fmt.Errorf("go test output: line %d: not a JSON event object", n)
		}
		if e.Action == "" {
			return Result{}, fmt.Errorf("go test output: line %d: event has no Action", n)
		}
		if e.Test == "" {
			packageEvent(&res, e)
			continue
		}
		pkg, ok := strings.CutPrefix(e.Package, modulePrefix)
		if !ok {
			return Result{}, fmt.Errorf("go test output: line %d: package is not in this module", n)
		}
		key := Key{pkg, e.Test}
		switch e.Action {
		case "pass":
			res.Passed[key] = true
		case "skip":
			res.Skipped[key] = true
		case "fail":
			res.Failed[key] = true
		case "output":
			res.Output[key] = append(res.Output[key], e.Output)
			continue
		default:
			continue
		}
		results++
	}
	if err := sc.Err(); err != nil {
		return Result{}, fmt.Errorf("go test output: %w", err)
	}
	if results == 0 {
		return Result{}, errors.New("go test output: no test result, so the run proves nothing")
	}
	return res, nil
}

// packageEvent records an event that no test owns. Its key is the package
// (or, for a build event, the import path) without the module prefix; it is
// only displayed, so a path outside the module is kept and not refused.
func packageEvent(res *Result, e event) {
	key := cmp.Or(e.Package, e.ImportPath)
	key = strings.TrimPrefix(key, modulePrefix)
	switch e.Action {
	case "output", "build-output":
		res.PackageOutput[key] = append(res.PackageOutput[key], e.Output)
	case "fail", "build-fail":
		res.FailedPackages[key] = true
	}
}

// Check returns one line for each violation, sorted:
//   - a skip that skips does not list;
//   - a skips entry with no skip in this run (stale: the list only shrinks to
//     the truth);
//   - a required test that did not pass.
func Check(res Result, skips, required map[Key]string) []string {
	var out []string
	for key := range res.Skipped {
		if _, ok := skips[key]; !ok {
			out = append(out, "skipped and not in the permitted skips: "+key.String())
		}
	}
	for key := range skips {
		if !res.Skipped[key] {
			out = append(out, "permitted skip did not skip (remove the entry): "+key.String())
		}
	}
	for key := range required {
		if !res.Passed[key] {
			out = append(out, "required test did not pass: "+key.String())
		}
	}
	slices.Sort(out)
	return out
}
