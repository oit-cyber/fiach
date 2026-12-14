// Command skipgate fails a go test -json run that skipped a test without a
// listed reason, or in which a required test did not pass. A skipped safety
// test looks the same as a passed one in "go test" output, so a green run
// proves nothing about it without this gate.
//
//	go test -json ./... | go run ./tools/skipgate -skips tools/skipgate/skips.tsv -required tools/skipgate/required.tsv
//
// Exit 0: clean. Exit 1: a violation, a failed test, or input it cannot read.
package main

import (
	"cmp"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run writes the report to stdout and an error to stderr. A failed write
// fails the run, so a gate that could not report never passes.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	report, ok, err := gate(args, stdin, stderr)
	if err != nil {
		// Exit 1 whether or not this write succeeds: nothing is left to report to.
		if _, werr := fmt.Fprintln(stderr, "skipgate:", err); werr != nil {
			return 1
		}
		return 1
	}
	if _, err := io.WriteString(stdout, report); err != nil || !ok {
		return 1
	}
	return 0
}

// gate reads the lists and the run, and returns the report and whether the
// run is clean. flagOut receives the flag package's own usage text.
func gate(args []string, stdin io.Reader, flagOut io.Writer) (string, bool, error) {
	fs := flag.NewFlagSet("skipgate", flag.ContinueOnError)
	fs.SetOutput(flagOut)
	skipsPath := fs.String("skips", "", "file of permitted skips (package, test, reason)")
	requiredPath := fs.String("required", "", "file of required tests (package, test, reason)")
	if err := fs.Parse(args); err != nil || *skipsPath == "" || *requiredPath == "" || fs.NArg() != 0 {
		return "", false, errors.New("usage: skipgate -skips FILE -required FILE < go-test.json")
	}
	skips, err := loadFile(*skipsPath)
	if err != nil {
		return "", false, err
	}
	required, err := loadFile(*requiredPath)
	if err != nil {
		return "", false, err
	}
	res, err := ReadEvents(stdin)
	if err != nil {
		return "", false, err
	}

	var b strings.Builder
	failed := make([]Key, 0, len(res.Failed))
	for key := range res.Failed {
		failed = append(failed, key)
	}
	slices.SortFunc(failed, byKey)
	// -json hides the output of a failed test, so the report carries it.
	for _, key := range failed {
		b.WriteString("--- FAIL: " + key.String() + "\n")
		for _, line := range res.Output[key] {
			b.WriteString(line)
		}
	}
	// A failed package with no failed test (a build failure, a timeout): print
	// its own output and the output of each of its tests with no final action.
	for _, pkg := range slices.Sorted(maps.Keys(res.FailedPackages)) {
		b.WriteString("--- FAIL: package " + pkg + "\n")
		for _, line := range res.PackageOutput[pkg] {
			b.WriteString(line)
		}
		for _, key := range slices.SortedFunc(maps.Keys(res.Output), byKey) {
			if key.Package == pkg && !res.Passed[key] && !res.Skipped[key] && !res.Failed[key] {
				for _, line := range res.Output[key] {
					b.WriteString(line)
				}
			}
		}
	}
	violations := Check(res, skips, required)
	for _, v := range violations {
		b.WriteString("skipgate: " + v + "\n")
	}
	if len(failed) > 0 || len(res.FailedPackages) > 0 || len(violations) > 0 {
		return b.String(), false, nil
	}
	fmt.Fprintf(&b, "skipgate: %d passed, %d permitted skips, %d required tests passed\n",
		len(res.Passed), len(res.Skipped), len(required))
	return b.String(), true, nil
}

func byKey(x, y Key) int {
	return cmp.Or(cmp.Compare(x.Package, y.Package), cmp.Compare(x.Test, y.Test))
}

func loadFile(path string) (_ map[Key]string, err error) {
	f, err := os.Open(path) //nolint:gosec // G304: the Makefile names the list file.
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	return LoadList(path, f)
}
