package actionlog

import (
	"errors"
	"fmt"
	"os"

	"github.com/oit-cyber/fiach/internal/oserr"
)

// ErrLocked means the lock file of the log exists: another writer holds it,
// or a crash left a stale one.
var ErrLocked = errors.New("actionlog: the log is locked")

// LockPath returns the lock file that Lock creates for the log at logPath.
// Callers name this path in their messages, so the operator removes the file
// that Lock created.
func LockPath(logPath string) string {
	return logPath + ".lock"
}

// Lock creates LockPath(path) with O_EXCL, so one writer at a time passes. The
// returned function removes the lock file. A lock that already exists is
// never removed here: a crash can leave a stale lock, and only the operator
// can tell a stale lock from a live one.
func Lock(path string) (unlock func() error, err error) {
	lock := LockPath(path)
	f, err := os.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:gosec // G304: the path is operator configuration.
	if errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("%w: lock file %q exists; a crash can leave a stale lock, which the operator removes by hand", ErrLocked, lock)
	}
	if err != nil {
		return nil, fmt.Errorf("actionlog: create lock %q: %w", lock, oserr.Inner(err))
	}
	if err := f.Close(); err != nil {
		return nil, errors.Join(fmt.Errorf("actionlog: close lock %q: %w", lock, oserr.Inner(err)), removeLock(lock))
	}
	return func() error { return removeLock(lock) }, nil
}

func removeLock(lock string) error {
	if err := os.Remove(lock); err != nil {
		return fmt.Errorf("actionlog: remove lock %q: %w", lock, oserr.Inner(err))
	}
	return nil
}
