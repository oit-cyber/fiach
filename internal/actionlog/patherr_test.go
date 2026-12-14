package actionlog

import (
	"crypto/ed25519"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// oddName is a file name that an attacker could pick: a newline and a
// right-to-left override. Issue #11, item 2: neither may reach an error
// text raw, and the error must name the path in its %q form.
const oddName = "a\nb\u202ec"

func checkEscaped(t *testing.T, site string, err error, path string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: no error", site)
	}
	msg := err.Error()
	if strings.Contains(msg, "a\nb") || strings.ContainsRune(msg, '\u202e') {
		t.Errorf("%s: raw path in %q", site, msg)
	}
	if !strings.Contains(msg, strconv.Quote(path)) {
		t.Errorf("%s: %q does not name %s", site, msg, strconv.Quote(path))
	}
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("%s: errors.Is(fs.ErrNotExist) = false for %q", site, msg)
	}
}

func TestPathErrorsAreEscaped(t *testing.T) {
	missing := filepath.Join(t.TempDir(), oddName, "log") // the parent does not exist
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))

	_, err := Lock(missing)
	checkEscaped(t, "Lock", err, LockPath(missing))

	_, err = Open(missing, key)
	checkEscaped(t, "Open", err, missing)

	_, err = LoadKey(missing)
	checkEscaped(t, "LoadKey", err, missing)

	checkEscaped(t, "syncDir", syncDir(filepath.Dir(missing)), filepath.Dir(missing))

	// unlock: the lock file is gone when unlock runs.
	path := filepath.Join(t.TempDir(), oddName)
	unlock, err := Lock(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(LockPath(path)); err != nil {
		t.Fatal(err)
	}
	checkEscaped(t, "unlock", unlock(), LockPath(path))
}
