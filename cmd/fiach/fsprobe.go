package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/oit-cyber/fiach/internal/oserr"
)

// linkFile makes the hard link that the probe tests. Only tests replace it.
var linkFile = os.Link

// requireHardLinks checks that dir can hold a hard link. FAT and exFAT
// cannot, and plan and assess need one to publish a file. The probe creates
// a file with O_EXCL, links it to a second random name, and removes both,
// also when the link fails. A failed link gives the refusal. A failed create
// or removal gives its own error, so a missing or read-only folder is never
// reported as a FAT disk.
func requireHardLinks(dir string) error {
	first, err := probeName()
	if err != nil {
		return err
	}
	p1 := filepath.Join(dir, first)
	f, err := os.OpenFile(p1, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: the operator's folder and a random name.
	if err != nil {
		return fmt.Errorf("create link probe in %q: %w", dir, oserr.Inner(err))
	}
	if err := f.Close(); err != nil {
		return errors.Join(fmt.Errorf("close link probe: %w", err), removeProbe(p1))
	}
	second, err := probeName()
	if err != nil {
		return errors.Join(err, removeProbe(p1))
	}
	p2 := filepath.Join(dir, second)
	var refusal error
	if err := linkFile(p1, p2); err != nil {
		refusal = &linkRefusal{cause: linkCause(err)}
	}
	// The second name exists only when the link worked. Removing it on
	// every path keeps the folder listing the same as before the probe.
	return errors.Join(refusal, removeProbe(p1), removeProbe(p2))
}

// linkRefusal is the refusal text for a failed link. It keeps the errno, so a
// full disk or a permission fault stays visible to errors.Is. It never keeps
// the probe paths, which are random names of no use to the operator.
type linkRefusal struct{ cause error }

func (*linkRefusal) Error() string {
	return "the case folder must be on a disk that supports hard links (not FAT or exFAT)"
}

func (r *linkRefusal) Unwrap() error { return r.cause }

// linkCause returns the errno inside a *os.LinkError, without its paths.
func linkCause(err error) error {
	var le *os.LinkError
	if errors.As(err, &le) {
		return le.Err
	}
	return err
}

// probeName gives a name that real files do not use, so the probe never
// touches a file the operator keeps.
func probeName() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("link probe name: %w", err)
	}
	return ".fiach-linkprobe-" + hex.EncodeToString(b[:]), nil
}

// removeProbe treats a missing file as removed. Any other failure is returned,
// because a left-over probe file is a fault the operator must see.
func removeProbe(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove link probe %q: %w", path, oserr.Inner(err))
	}
	return nil
}
