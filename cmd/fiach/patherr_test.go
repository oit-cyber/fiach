package main

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/oit-cyber/fiach/internal/actionlog"
)

// Issue #11, item 2: an action log path with a newline and a right-to-left
// override must reach the error only in its %q form.
func TestLogHead_OpenErrorEscapesPath(t *testing.T) {
	notDir := filepath.Join(t.TempDir(), "a\nb\u202ec")
	if err := os.WriteFile(notDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(notDir, "log") // the parent is a file: ENOTDIR, not ErrNotExist
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	_, err := logHead(path, key, "acme-water", actionlog.Head{})
	if err == nil {
		t.Fatal("no error")
	}
	msg := err.Error()
	if strings.Contains(msg, "a\nb") || strings.ContainsRune(msg, '\u202e') {
		t.Errorf("raw path in %q", msg)
	}
	if !strings.Contains(msg, strconv.Quote(path)) {
		t.Errorf("%q does not name %s", msg, strconv.Quote(path))
	}
	if !errors.Is(err, syscall.ENOTDIR) {
		t.Errorf("errors.Is(ENOTDIR) = false for %q", msg)
	}
}
