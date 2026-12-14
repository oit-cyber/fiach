package oserr

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"testing"
)

// odd is a path that an attacker could pick: a newline and a right-to-left
// override. Neither may reach an error text raw.
const odd = "case/a\nb\u202ec"

// raw reports whether the error text holds the path bytes. A newline alone
// proves nothing: errors.Join puts one between its parts.
func raw(err error) bool {
	return strings.Contains(err.Error(), "a\nb") || strings.ContainsRune(err.Error(), '\u202e')
}

func TestInner(t *testing.T) {
	pathErr := &os.PathError{Op: "open", Path: odd, Err: syscall.ENOENT}
	linkErr := &os.LinkError{Op: "link", Old: odd, New: odd + "2", Err: syscall.EEXIST}
	closeErr := &os.PathError{Op: "close", Path: odd, Err: syscall.EIO}
	plain := errors.New("plain")
	cases := []struct {
		name string
		in   error
		is   []error // every one of these must survive
	}{
		{"path error", pathErr, []error{fs.ErrNotExist}},
		{"link error", linkErr, []error{fs.ErrExist}},
		{"wrapped path error", fmt.Errorf("sync dir: %w", pathErr), []error{fs.ErrNotExist}},
		{"join keeps each inner error", errors.Join(pathErr, closeErr), []error{fs.ErrNotExist, syscall.EIO}},
		{"wrapped join keeps each inner error", fmt.Errorf("sync: %w", errors.Join(pathErr, closeErr)), []error{fs.ErrNotExist, syscall.EIO}},
		{"join with a plain error", errors.Join(plain, pathErr), []error{plain, fs.ErrNotExist}},
	}
	for _, c := range cases {
		if !raw(c.in) {
			t.Fatalf("%s: control: the input has no raw path, so the test proves nothing", c.name)
		}
		got := Inner(c.in)
		if raw(got) {
			t.Errorf("%s: raw path in %q", c.name, got)
		}
		for _, want := range c.is {
			if !errors.Is(got, want) {
				t.Errorf("%s: errors.Is(%v) = false", c.name, want)
			}
		}
	}
}

func TestInner_KeepsOtherErrors(t *testing.T) {
	if Inner(nil) != nil {
		t.Error("Inner(nil) is not nil")
	}
	plain := fmt.Errorf("context: %w", errors.New("plain"))
	if got := Inner(plain); got != plain { //nolint:errorlint // identity: Inner must return the same error
		t.Errorf("Inner changed an error with no path: %v", got)
	}
}
