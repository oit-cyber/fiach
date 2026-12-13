package actionlog

import (
	"errors"
	"fmt"
	"os"
)

// ErrLocked means the lock file of the log exists: another writer holds it,
// or a crash left a stale one.
var ErrLocked = errors.New("actionlog: the log is locked")

// Lock creates path+".lock" with O_EXCL, so one writer at a time passes. The
// returned function removes the lock file. A lock that already exists is
// never removed here: a crash can leave a stale lock, and only the operator
// can tell a stale lock from a live one.
func Lock(path string) (unlock func() error, err error) {
	lock := path + ".lock"
	f, err := os.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:gosec // G304: the path is operator configuration.
	if errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("%w: lock file %q exists; a crash can leave a stale lock, which the operator removes by hand", ErrLocked, lock)
	}
	if err != nil {
		return nil, fmt.Errorf("actionlog: create lock: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, errors.Join(fmt.Errorf("actionlog: close lock: %w", err), os.Remove(lock))
	}
	return func() error { return os.Remove(lock) }, nil
}
