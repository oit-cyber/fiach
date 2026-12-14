package main

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/oit-cyber/fiach/internal/actionlog"
)

// pathHostile holds a newline and a right-to-left override, as an attacker
// picks to make a filter drop a path or a log line bend.
const pathHostile = "a\nb\u202ec"

// hostileFile makes a regular file with a hostile name. A path below it fails
// with ENOTDIR, which errors.Is(fs.ErrNotExist) does not match.
func hostileFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), pathHostile)
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// hostileDir makes a folder with a hostile name and mode 0700.
func hostileDir(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), pathHostile)
	if err := os.Mkdir(p, 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

// hostileMissing gives a path with a hostile name that does not exist.
func hostileMissing(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), pathHostile, "x")
}

// checkNoRawPath fails when err holds the raw hostile path, when named is not
// in its %q form (an empty named skips this), or when errors.Is misses want.
func checkNoRawPath(t *testing.T, err error, named string, want error) {
	t.Helper()
	if err == nil {
		t.Fatal("no error")
	}
	msg := err.Error()
	if strings.Contains(msg, "a\nb") || strings.ContainsRune(msg, '\u202e') {
		t.Errorf("raw path in %q", msg)
	}
	if named != "" && !strings.Contains(msg, strconv.Quote(named)) {
		t.Errorf("%q does not name %s", msg, strconv.Quote(named))
	}
	if !errors.Is(err, want) {
		t.Errorf("errors.Is(%v) = false for %q", want, msg)
	}
}

func TestAssess_PathErrorsEscapePaths(t *testing.T) {
	t.Run("create report directory", func(t *testing.T) {
		out := filepath.Join(hostileFile(t), "sub")
		_, err := runAssess(assessArgs(t, out)[1:], io.Discard, io.Discard, fixedNow)
		checkNoRawPath(t, err, out, syscall.ENOTDIR)
	})
	t.Run("open zip", func(t *testing.T) {
		zip := filepath.Join(t.TempDir(), pathHostile, "z.zip")
		args := assessArgs(t, filepath.Join(t.TempDir(), "out"))[1:]
		for i, a := range args {
			if a == "-zip" {
				args[i+1] = zip
			}
		}
		_, err := runAssess(args, io.Discard, io.Discard, fixedNow)
		checkNoRawPath(t, err, zip, fs.ErrNotExist)
	})
}

func TestHashFile_PathErrorsEscapePaths(t *testing.T) {
	missing := hostileMissing(t)
	_, err := hashFile(missing)
	checkNoRawPath(t, err, missing, fs.ErrNotExist)

	// A folder opens, and then the read fails with EISDIR.
	dir := hostileDir(t)
	_, err = hashFile(dir)
	checkNoRawPath(t, err, dir, syscall.EISDIR)
}

func TestReadInventory_PathErrorsEscapePaths(t *testing.T) {
	missing := hostileMissing(t)
	_, err := readInventory(missing)
	checkNoRawPath(t, err, missing, fs.ErrNotExist)

	dir := hostileDir(t)
	_, err = readInventory(dir)
	checkNoRawPath(t, err, dir, syscall.EISDIR)
}

func TestNoReportIn_PathErrorEscapesPath(t *testing.T) {
	dir := filepath.Join(hostileFile(t), "sub")
	checkNoRawPath(t, noReportIn(dir), dir, syscall.ENOTDIR)
}

func TestWriteNew_PathErrorEscapesPath(t *testing.T) {
	p := filepath.Join(hostileFile(t), "report.json")
	checkNoRawPath(t, writeNew(p, []byte("x")), p, syscall.ENOTDIR)
}

func TestReplaceChecked_PathErrorsEscapePaths(t *testing.T) {
	t.Run("create temporary file", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), pathHostile)
		err := replaceChecked(filepath.Join(dir, "people.csv"), []byte("x"))
		checkNoRawPath(t, err, dir, fs.ErrNotExist)
	})
	t.Run("replace people list", func(t *testing.T) {
		// A valid list reaches the rename; a folder at the target makes it fail.
		ob := newObEnv(t)
		ob.record(t, ob.custodian(t))
		ob.peopleInit(t)
		ob.add(t, ob.person(t, "op.key", "Alex Operator", "operator"))
		body := readFile(t, ob.path("people.csv"))
		target := hostileDir(t)
		// The errno of a rename over a folder differs by file system, so the
		// test asks the same file system what it gives.
		probe := filepath.Join(filepath.Dir(target), "probe")
		if werr := os.WriteFile(probe, nil, 0o600); werr != nil {
			t.Fatal(werr)
		}
		var le *os.LinkError
		if !errors.As(os.Rename(probe, target), &le) {
			t.Fatal("a rename over a folder did not fail")
		}
		if rerr := os.Remove(probe); rerr != nil {
			t.Fatal(rerr)
		}
		err := replaceChecked(target, body)
		checkNoRawPath(t, err, target, le.Err)
		// The temporary file is gone, so the folder holds only the target.
		names, derr := os.ReadDir(filepath.Dir(target))
		if derr != nil || len(names) != 1 {
			t.Errorf("temporary file left: %v, %v", names, derr)
		}
	})
}

func TestLoadStoreKey_PathErrorsEscapePaths(t *testing.T) {
	missing := hostileMissing(t)
	_, err := loadStoreKey(missing)
	checkNoRawPath(t, err, missing, fs.ErrNotExist)

	dir := hostileDir(t)
	_, err = loadStoreKey(dir)
	checkNoRawPath(t, err, dir, syscall.EISDIR)
}

func TestGraphPaths_CheckErrorEscapesPath(t *testing.T) {
	e := newGraphEnv(t)
	e.out = filepath.Join(hostileFile(t), "sub")
	_, err := runGraphPaths(e.pathsArgs("reach-ot")[2:], io.Discard, io.Discard, fixedNow)
	checkNoRawPath(t, err, e.out+".json", syscall.ENOTDIR)
}

func TestPlan_CheckErrorEscapesPath(t *testing.T) {
	e := newPlanEnv(t)
	e.out = filepath.Join(hostileFile(t), "plan.json")
	_, err := runPlan(e.args()[1:], io.Discard, io.Discard, fixedNow)
	checkNoRawPath(t, err, e.out, syscall.ENOTDIR)
}

func TestSyncDir_PathErrorEscapesPath(t *testing.T) {
	dir := hostileMissing(t)
	checkNoRawPath(t, syncDir(dir), dir, fs.ErrNotExist)
}

func TestBuildBundleFile_CreateErrorEscapesPath(t *testing.T) {
	out := hostileMissing(t)
	_, err := buildBundleFile("unused", out, "c", "d")
	checkNoRawPath(t, err, out, fs.ErrNotExist)
}

func TestVerifyLog_PathErrorsEscapePaths(t *testing.T) {
	e := newGraphEnv(t)
	chain, err := loadChain(e.people, e.customer)
	if err != nil {
		t.Fatal(err)
	}
	missing := hostileMissing(t)
	_, _, err = verifyLog(missing, chain, actionlog.Head{})
	checkNoRawPath(t, err, missing, fs.ErrNotExist)

	// A folder opens, and then the read fails with EISDIR.
	dir := hostileDir(t)
	_, _, err = verifyLog(dir, chain, actionlog.Head{})
	checkNoRawPath(t, err, "", syscall.EISDIR)
}

func TestRequireHardLinks_CreateErrorEscapesPath(t *testing.T) {
	dir := hostileMissing(t)
	checkNoRawPath(t, requireHardLinks(dir), dir, fs.ErrNotExist)
}

func TestRemoveProbe_PathErrorEscapesPath(t *testing.T) {
	p := filepath.Join(hostileFile(t), ".fiach-linkprobe-x") // ENOTDIR is not ErrNotExist
	checkNoRawPath(t, removeProbe(p), p, syscall.ENOTDIR)
}

// people add checks for a signature file before any write. The Lstat error
// of that check must name the path with %q.
func TestPeopleAdd_SignatureCheckEscapesPath(t *testing.T) {
	notDir := filepath.Join(t.TempDir(), "a\nb\u202ec")
	if err := os.WriteFile(notDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	list := filepath.Join(notDir, "people.csv") // the parent is a file: ENOTDIR
	code, _, stderr := runCLI([]string{"people", "add", "-people", list, "-key-id", "k",
		"-person", "p", "-roles", "approver", "-public-key", "00"})
	if code != exitError {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	if strings.Contains(stderr, "a\nb") || strings.ContainsRune(stderr, '\u202e') {
		t.Errorf("raw path in %q", stderr)
	}
	if !strings.Contains(stderr, strconv.Quote(list+".sig")) {
		t.Errorf("%q does not name %s", stderr, strconv.Quote(list+".sig"))
	}
}

// readLimited reads the plan and the token for plan, approve and respond.
// Its open and read errors must name the path with %q only.
func TestReadLimited_PathErrorsEscapePaths(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a\nb\u202ec")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		path   string
		target error
	}{
		"open": {filepath.Join(dir, "missing.json"), fs.ErrNotExist},
		"read": {dir, syscall.EISDIR}, // a folder opens, then the read fails
	} {
		_, err := readLimited(c.path, 1<<10, "plan")
		if err == nil {
			t.Fatalf("%s: no error", name)
		}
		msg := err.Error()
		if strings.Contains(msg, "a\nb") || strings.ContainsRune(msg, '\u202e') {
			t.Errorf("%s: raw path in %q", name, msg)
		}
		if !strings.Contains(msg, strconv.Quote(c.path)) {
			t.Errorf("%s: %q does not name %s", name, msg, strconv.Quote(c.path))
		}
		if !errors.Is(err, c.target) {
			t.Errorf("%s: errors.Is(%v) = false for %q", name, c.target, msg)
		}
	}
}
