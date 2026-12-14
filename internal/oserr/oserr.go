// Package oserr removes the path from an OS error. A path can come from an
// attacker, so the site that knows the path names it with %q, and the error
// it wraps must not repeat the path raw.
package oserr

import (
	"errors"
	"os"
)

// Inner returns err without the raw paths of its *os.PathError and
// *os.LinkError values: each one becomes its inner error, so errors.Is still
// finds fs.ErrNotExist and the like. In a joined error every part is kept,
// not only the first. The text of a wrapper that holds a path error is
// dropped with it, because that text repeats the raw path; the caller adds
// its own context. An error with no path error inside is returned as is.
func Inner(err error) error {
	if !hasPath(err) {
		return err
	}
	switch e := err.(type) { //nolint:errorlint // one level at a time: errors.As would skip the wrappers in between
	case *os.PathError:
		return e.Err
	case *os.LinkError:
		return e.Err
	case interface{ Unwrap() []error }:
		parts := e.Unwrap()
		out := make([]error, 0, len(parts))
		for _, p := range parts {
			out = append(out, Inner(p))
		}
		return errors.Join(out...)
	case interface{ Unwrap() error }:
		return Inner(e.Unwrap())
	}
	return err // unreachable: hasPath found a path error below err
}

func hasPath(err error) bool {
	var pe *os.PathError
	var le *os.LinkError
	return errors.As(err, &pe) || errors.As(err, &le)
}
