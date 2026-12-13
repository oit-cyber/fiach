package actionlog

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLock_RefusesSecondHolderUntilUnlock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.jsonl")
	unlock, err := Lock(path)
	if err != nil {
		t.Fatalf("first Lock: %v", err)
	}
	_, err = Lock(path)
	if !errors.Is(err, ErrLocked) {
		t.Fatalf("second Lock err = %v, want ErrLocked", err)
	}
	if !strings.Contains(err.Error(), `"`+path+`.lock"`) {
		t.Fatalf("error %q does not name the quoted lock path", err)
	}
	if _, statErr := os.Stat(path + ".lock"); statErr != nil {
		t.Fatalf("the refused Lock must leave the lock: %v", statErr)
	}
	if err := unlock(); err != nil {
		t.Fatalf("unlock: %v", err)
	}
	unlock2, err := Lock(path)
	if err != nil {
		t.Fatalf("Lock after unlock: %v", err)
	}
	if err := unlock2(); err != nil {
		t.Fatalf("unlock 2: %v", err)
	}
}
