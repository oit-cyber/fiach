package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// linkStub counts the link calls. When fail is set, the link returns EPERM,
// which is what FAT and exFAT give.
type linkStub struct {
	calls int
	fail  bool
}

// stubLink replaces linkFile for one test. The real link runs when fail is
// false, so a passing probe really makes a hard link.
func stubLink(t *testing.T) *linkStub {
	t.Helper()
	s := &linkStub{}
	orig := linkFile
	linkFile = func(oldname, newname string) error {
		s.calls++
		if s.fail {
			return &os.LinkError{Op: "link", Old: oldname, New: newname, Err: syscall.EPERM}
		}
		return orig(oldname, newname)
	}
	t.Cleanup(func() { linkFile = orig })
	return s
}

func TestRequireHardLinks_OK(t *testing.T) {
	s := stubLink(t)
	if err := requireHardLinks(t.TempDir()); err != nil {
		t.Fatalf("requireHardLinks: %v", err)
	}
	if s.calls != 1 {
		t.Fatalf("link called %d times, want 1", s.calls)
	}
}

func TestRequireHardLinks_LeavesNoFile(t *testing.T) {
	for _, fail := range []bool{false, true} {
		name := "link works"
		if fail {
			name = "link fails"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			before := dirNames(t, dir)
			s := stubLink(t)
			s.fail = fail
			err := requireHardLinks(dir)
			// Positive control: the probe ran the link, so an empty listing
			// is not just a probe that did nothing.
			if s.calls != 1 {
				t.Fatalf("link called %d times, want 1", s.calls)
			}
			if (err != nil) != fail {
				t.Fatalf("err = %v, want failure %v", err, fail)
			}
			if after := dirNames(t, dir); !slices.Equal(before, after) {
				t.Fatalf("folder changed: before %v, after %v", before, after)
			}
		})
	}
}

func TestRequireHardLinks_RefusesFAT(t *testing.T) {
	s := stubLink(t)
	s.fail = true
	err := requireHardLinks(t.TempDir())
	const want = "the case folder must be on a disk that supports hard links (not FAT or exFAT)"
	if err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %q", err, want)
	}
}

// A folder that does not exist fails at create, so the error must not
// blame the disk type.
func TestRequireHardLinks_CreateFailureIsNotFAT(t *testing.T) {
	s := stubLink(t)
	err := requireHardLinks(filepath.Join(t.TempDir(), "missing"))
	if err == nil || strings.Contains(err.Error(), "hard links") {
		t.Fatalf("err = %v, want a create error", err)
	}
	if s.calls != 0 {
		t.Fatalf("link called %d times after a failed create", s.calls)
	}
}

// When the link fails and the first probe cannot be removed, both errors
// are returned. The probe is made a non-empty folder so that its removal fails.
func TestRequireHardLinks_RemoveFailureIsReturned(t *testing.T) {
	orig := linkFile
	linkFile = func(oldname, newname string) error {
		if err := os.Remove(oldname); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(oldname, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(oldname, "kept"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		return &os.LinkError{Op: "link", Old: oldname, New: newname, Err: syscall.EPERM}
	}
	t.Cleanup(func() { linkFile = orig })
	err := requireHardLinks(t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "hard links") || !strings.Contains(err.Error(), "remove link probe") {
		t.Fatalf("err = %v, want the refusal and the removal error", err)
	}
	if !errors.Is(err, syscall.ENOTEMPTY) {
		t.Fatalf("removal error not kept: %v", err)
	}
}

// A link can fail for a cause other than FAT, for example a full disk. The
// refusal text stays the same, and the cause stays reachable through Unwrap.
func TestRequireHardLinks_KeepsTheLinkCause(t *testing.T) {
	orig := linkFile
	linkFile = func(oldname, newname string) error {
		return &os.LinkError{Op: "link", Old: oldname, New: newname, Err: syscall.ENOSPC}
	}
	t.Cleanup(func() { linkFile = orig })
	dir := t.TempDir()
	err := requireHardLinks(dir)
	const want = "the case folder must be on a disk that supports hard links (not FAT or exFAT)"
	if err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %q", err, want)
	}
	if !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("errors.Is(err, ENOSPC) = false: the cause is dropped")
	}
	// Positive control: the check can fail. The cause is not any errno.
	if errors.Is(err, syscall.EPERM) {
		t.Fatalf("errors.Is(err, EPERM) = true: the check cannot tell causes apart")
	}
	// The path of the probe file stays out of the error chain.
	var le *os.LinkError
	if errors.As(err, &le) {
		t.Fatalf("the *os.LinkError (with its paths) is in the chain: %v", le)
	}
}
