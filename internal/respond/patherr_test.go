package respond

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// oddName is a file name that an attacker or a careless operator could
// pick: a newline and a right-to-left override. Neither may reach an error
// text raw, and an error that names a path names it in its %q form.
const oddName = "a\nb\u202ec"

func TestCheckLogPathErrorIsEscaped(t *testing.T) {
	// The log path has a regular file as its parent, so the open fails with
	// ENOTDIR and not ErrNotExist.
	file := filepath.Join(t.TempDir(), oddName)
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(file, "log")
	err := checkLog(Config{LogPath: logPath}, "req", "plan")
	if err == nil {
		t.Fatal("checkLog: no error")
	}
	msg := err.Error()
	if strings.Contains(msg, "a\nb") || strings.ContainsRune(msg, '\u202e') {
		t.Errorf("raw path in %q", msg)
	}
	if !errors.Is(err, syscall.ENOTDIR) {
		t.Errorf("errors.Is(ENOTDIR) = false for %q", msg)
	}
	if !strings.Contains(msg, strconv.Quote(logPath)) {
		t.Errorf("%q does not name the path with %%q", msg)
	}
}
