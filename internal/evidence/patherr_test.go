package evidence

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// oddName is a folder name that an attacker or a careless operator could
// pick: a newline and a right-to-left override. Neither may reach an error
// text raw, and an error that names a path names it in its %q form.
const oddName = "a\nb\u202ec"

func checkNoRawPath(t *testing.T, site string, err error, target error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: no error", site)
	}
	msg := err.Error()
	if strings.Contains(msg, "a\nb") || strings.ContainsRune(msg, '\u202e') {
		t.Errorf("%s: raw path in %q", site, msg)
	}
	if !errors.Is(err, target) {
		t.Errorf("%s: errors.Is(%v) = false for %q", site, target, msg)
	}
}

func TestPathErrorsAreEscaped(t *testing.T) {
	// Open: the root's parent is a file, so MkdirAll fails with ENOTDIR.
	file := filepath.Join(t.TempDir(), oddName)
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Open(filepath.Join(file, "store"), 1<<20)
	checkNoRawPath(t, "Open", err, syscall.ENOTDIR)
	if err != nil && !strings.Contains(err.Error(), strconv.Quote(filepath.Join(file, "store", "tmp"))) {
		t.Errorf("Open: %q does not name the folder with %%q", err)
	}

	// Put: the tmp folder is gone, so CreateTemp fails.
	root := filepath.Join(t.TempDir(), oddName)
	s, err := Open(root, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "tmp")); err != nil {
		t.Fatal(err)
	}
	_, err = s.Put(strings.NewReader("x"), strings.Repeat("a", 64))
	checkNoRawPath(t, "Put", err, fs.ErrNotExist)

	// syncDir: the folder does not exist.
	missing := filepath.Join(t.TempDir(), oddName)
	err = syncDir(missing)
	checkNoRawPath(t, "syncDir", err, fs.ErrNotExist)
	if err != nil && !strings.Contains(err.Error(), strconv.Quote(missing)) {
		t.Errorf("syncDir: %q does not name the folder with %%q", err)
	}
}
