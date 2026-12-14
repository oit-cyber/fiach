// Package evidence keeps raw input files read-only under their SHA-256 and
// returns the exact bytes behind an EvidenceRef, so every finding and action
// can be traced to, and re-checked against, the record that caused it.
package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/oit-cyber/fiach/internal/oserr"
)

// MaxRecordLen bounds one record read through a Ref, so a hostile Ref cannot
// make Read allocate an input-sized buffer.
const MaxRecordLen = 1 << 20

// Errors returned by the store. Callers match them with errors.Is.
var (
	// ErrTooLarge means an input is above the store's size limit.
	ErrTooLarge = errors.New("evidence: input exceeds the size limit")
	// ErrInvalidHash means a hash is not 64 lowercase hex characters.
	ErrInvalidHash = errors.New("evidence: not a lowercase hex SHA-256")
	// ErrInvalidRef means a Ref cannot point at a record in a stored input.
	ErrInvalidRef = errors.New("evidence: invalid reference")
	// ErrRecordMismatch means the stored bytes changed after the Ref was made.
	ErrRecordMismatch = errors.New("evidence: record bytes do not match the reference hash")
	// ErrNotFound means no stored input has the requested hash.
	ErrNotFound = errors.New("evidence: input not found")
	// ErrStoreCorrupt means stored bytes no longer match their hash name.
	ErrStoreCorrupt = errors.New("evidence: stored input does not match its hash")
	// ErrCollectorMismatch means the collector set of an input does not hold
	// the collector that a reference names.
	ErrCollectorMismatch = errors.New("evidence: the collector is not in the recorded collector set of the input")
	// ErrBadCollectorRecord means a collector record is not a sorted set of
	// lowercase hex SHA-256 lines with no repeat.
	ErrBadCollectorRecord = errors.New("evidence: the collector record is not a sorted set of SHA-256 lines")
)

// maxRecordTries bounds the read, change and check cycles of one collector
// record update, so that a record that keeps changing cannot hold Put.
const maxRecordTries = 8

// Input describes one stored input file.
type Input struct {
	SHA256          string
	CollectorSHA256 string
	Size            int64
}

// Ref points at one record inside a stored input.
type Ref struct {
	InputSHA256     string
	CollectorSHA256 string
	Offset          int64
	Length          int64
	RecordSHA256    string
	// Line and SourceIDs help a person find the record. The input's author
	// controls them, so nothing may rely on them.
	Line      int64
	SourceIDs []string
}

// Store is a content-addressed store of raw input files. Each input lives at
// inputs/<first two hex>/<sha256>, mode 0400, beside a <sha256>.collector file
// that names the collector binaries which produced it: one SHA-256 for each
// line, sorted, with no repeat, the lines joined by a newline and no newline
// at the end. A record of one collector is the bare hash, which is also the
// record of an earlier build. The same bytes can come from two collectors (an
// empty artifact is the same few bytes in every zip), so every pair is kept.
type Store struct {
	root    string
	maxSize int64
}

// Open returns a store rooted at root that accepts inputs up to maxSize bytes
// (inclusive).
func Open(root string, maxSize int64) (*Store, error) {
	if root == "" {
		return nil, errors.New("evidence: empty root")
	}
	// Put reads maxSize+1 bytes to tell "at the limit" from "over", so the
	// limit must leave room for that one byte.
	if maxSize <= 0 || maxSize == math.MaxInt64 {
		return nil, fmt.Errorf("evidence: size limit %d outside 1..MaxInt64-1", maxSize)
	}
	for _, dir := range []string{"tmp", "inputs"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
			return nil, fmt.Errorf("evidence: create %q: %w", filepath.Join(root, dir), oserr.Inner(err))
		}
	}
	return &Store{root: root, maxSize: maxSize}, nil
}

// Put stores r and records the SHA-256 of the collector that produced it.
// Storing the same bytes again adds the collector to the collector set of the
// input, and changes nothing when the set already holds it.
func (s *Store) Put(r io.Reader, collectorSHA256 string) (in Input, err error) {
	if !IsSHA256Hex(collectorSHA256) {
		return Input{}, fmt.Errorf("%w: collector hash", ErrInvalidHash)
	}

	tmp, err := os.CreateTemp(filepath.Join(s.root, "tmp"), "put-*")
	if err != nil {
		return Input{}, fmt.Errorf("evidence: temp file: %w", oserr.Inner(err))
	}
	tmpPath := tmp.Name()
	defer func() {
		// Once renamed into place the temp path is gone, so this removes
		// only a file that a failed Put left behind.
		if rmErr := os.Remove(tmpPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) && err == nil {
			err = fmt.Errorf("evidence: remove temp file: %w", oserr.Inner(rmErr))
		}
	}()

	h := sha256.New()
	// One byte past the limit is enough to tell "at the limit" from "over".
	n, copyErr := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r, s.maxSize+1))
	syncErr := tmp.Sync()
	closeErr := tmp.Close()
	switch {
	case copyErr != nil:
		return Input{}, fmt.Errorf("evidence: read input: %w", oserr.Inner(copyErr))
	case n > s.maxSize:
		return Input{}, fmt.Errorf("%w: more than %d bytes", ErrTooLarge, s.maxSize)
	case syncErr != nil:
		return Input{}, fmt.Errorf("evidence: sync temp file: %w", oserr.Inner(syncErr))
	case closeErr != nil:
		return Input{}, fmt.Errorf("evidence: close temp file: %w", oserr.Inner(closeErr))
	}

	in = Input{SHA256: hex.EncodeToString(h.Sum(nil)), CollectorSHA256: collectorSHA256, Size: n}
	dest := s.inputPath(in.SHA256)
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return Input{}, fmt.Errorf("evidence: create input dir: %w", oserr.Inner(err))
	}
	if err := s.recordCollector(in.SHA256, collectorSHA256); err != nil {
		return Input{}, err
	}

	existed, err := publish(tmpPath, dest)
	if err != nil {
		return Input{}, err
	}
	if existed {
		// An existing copy is checked, never trusted: a damaged copy must not
		// stand in for this input.
		if err := verifyStored(dest, in.SHA256); err != nil {
			return Input{}, err
		}
	}
	return in, nil
}

// publish makes the temp file at tmpPath read-only and links it at dest. It
// never replaces an existing file: Link fails when dest exists, and publish
// then reports existed=true. The caller still removes tmpPath.
func publish(tmpPath, dest string) (existed bool, err error) {
	if err := os.Chmod(tmpPath, 0o400); err != nil {
		return false, fmt.Errorf("evidence: make %q read-only: %w", filepath.Base(dest), oserr.Inner(err))
	}
	switch err := os.Link(tmpPath, dest); {
	case errors.Is(err, os.ErrExist):
		return true, nil
	case err != nil:
		return false, fmt.Errorf("evidence: link %q into place: %w", filepath.Base(dest), oserr.Inner(err))
	}
	return false, syncDir(filepath.Dir(dest))
}

// verifyStored rehashes a stored input. It runs only when an identical input
// is stored again, which is rare enough that the full read is cheap.
func verifyStored(path, wantSHA string) (err error) {
	f, err := os.Open(path) //nolint:gosec // G304: path built by inputPath from a computed hash.
	if err != nil {
		return fmt.Errorf("evidence: open stored input: %w", oserr.Inner(err))
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("evidence: close stored input: %w", oserr.Inner(closeErr))
		}
	}()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("evidence: read stored input: %w", oserr.Inner(err))
	}
	if hex.EncodeToString(h.Sum(nil)) != wantSHA {
		return fmt.Errorf("%w: %s", ErrStoreCorrupt, wantSHA)
	}
	return nil
}

// recordCollector adds the collector hash to the collector set of an input.
// The first record is written in full to a temp file and published with Link,
// so that no reader sees an empty or partial record. A later collector
// replaces the record with a rename of a full temp file. Each cycle reads the
// record again, so a concurrent Put that published first is seen and its
// collector kept.
func (s *Store) recordCollector(inputSHA, collectorSHA string) error {
	path := s.inputPath(inputSHA) + ".collector"
	for range maxRecordTries {
		set, err := s.Collectors(inputSHA)
		switch {
		case err == nil && slices.Contains(set, collectorSHA):
			return nil
		case err == nil:
			i, _ := slices.BinarySearch(set, collectorSHA)
			if err := s.writeRecord(path, slices.Insert(set, i, collectorSHA), true); err != nil {
				return err
			}
		case errors.Is(err, ErrNotFound):
			if err := s.writeRecord(path, []string{collectorSHA}, false); err != nil {
				return err
			}
		default:
			return err
		}
	}
	return fmt.Errorf("evidence: input %s: the collector record kept changing", inputSHA)
}

// writeRecord writes a collector set to a temp file and puts it at path: by
// rename when replace is true, else by Link, which leaves a record that a
// concurrent Put published first in place.
func (s *Store) writeRecord(path string, set []string, replace bool) (err error) {
	tmp, err := os.CreateTemp(filepath.Join(s.root, "tmp"), "collector-*")
	if err != nil {
		return fmt.Errorf("evidence: temp collector record: %w", oserr.Inner(err))
	}
	tmpPath := tmp.Name()
	defer func() {
		// A rename moved the temp file, so only a Link or a failure leaves it.
		if rmErr := os.Remove(tmpPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) && err == nil {
			err = fmt.Errorf("evidence: remove temp collector record: %w", oserr.Inner(rmErr))
		}
	}()
	_, writeErr := tmp.WriteString(strings.Join(set, "\n"))
	syncErr := tmp.Sync()
	closeErr := tmp.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return fmt.Errorf("evidence: write collector record: %w", oserr.Inner(err))
	}
	if !replace {
		_, err := publish(tmpPath, path)
		return err
	}
	if err := os.Chmod(tmpPath, 0o400); err != nil {
		return fmt.Errorf("evidence: make the collector record read-only: %w", oserr.Inner(err))
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("evidence: replace the collector record: %w", oserr.Inner(err))
	}
	return syncDir(filepath.Dir(path))
}

// Collectors returns the collector set of an input, sorted, or ErrNotFound
// when the input has no record. A record that is not a sorted set of
// lowercase hex SHA-256 lines with no repeat is refused with
// ErrBadCollectorRecord: a tampered record must not widen the provenance.
func (s *Store) Collectors(inputSHA string) ([]string, error) {
	// The error omits inputSHA: it is caller input and may be hostile.
	if !IsSHA256Hex(inputSHA) {
		return nil, fmt.Errorf("%w: input hash", ErrInvalidHash)
	}
	//nolint:gosec // G304: inputSHA is 64 lowercase hex (checked above), so
	// the path cannot leave the store.
	b, err := os.ReadFile(s.inputPath(inputSHA) + ".collector")
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, inputSHA)
	}
	if err != nil {
		return nil, fmt.Errorf("evidence: input %s: read collector record: %w", inputSHA, oserr.Inner(err))
	}
	set := strings.Split(string(b), "\n")
	for i, c := range set {
		if !IsSHA256Hex(c) || (i > 0 && set[i-1] >= c) {
			return nil, fmt.Errorf("%w: input %s, line %d", ErrBadCollectorRecord, inputSHA, i+1)
		}
	}
	return set, nil
}

// Collector returns the first collector hash, in sorted order, of the
// collector set of an input, or ErrNotFound when the input has no record. A
// caller that must cite one collector for the input, such as the collector
// of the artifact files in a zip, gets the same one on every call.
func (s *Store) Collector(inputSHA string) (string, error) {
	set, err := s.Collectors(inputSHA)
	if err != nil {
		return "", err
	}
	return set[0], nil
}

// Read returns the record bytes that ref points at, after checking them
// against ref.RecordSHA256 and the recorded collector.
func (s *Store) Read(ref Ref) (_ []byte, err error) {
	if err := ref.validate(); err != nil {
		return nil, err
	}

	recorded, err := s.Collectors(ref.InputSHA256)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(recorded, ref.CollectorSHA256) {
		return nil, fmt.Errorf("%w: the stored collector record does not match", ErrCollectorMismatch)
	}

	f, err := os.Open(s.inputPath(ref.InputSHA256)) //nolint:gosec // G304: hash validated above, as for ReadFile.
	if err != nil {
		return nil, fmt.Errorf("evidence: open input %s: %w", ref.InputSHA256, oserr.Inner(err))
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("evidence: close input: %w", oserr.Inner(closeErr))
		}
	}()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("evidence: stat input: %w", oserr.Inner(err))
	}
	if ref.Offset+ref.Length > fi.Size() {
		return nil, fmt.Errorf("%w: bytes %d+%d past end of %d-byte input", ErrInvalidRef, ref.Offset, ref.Length, fi.Size())
	}

	buf := make([]byte, ref.Length)
	if _, err := f.ReadAt(buf, ref.Offset); err != nil {
		return nil, fmt.Errorf("evidence: read record: %w", oserr.Inner(err))
	}
	got := sha256.Sum256(buf)
	if hex.EncodeToString(got[:]) != ref.RecordSHA256 {
		return nil, fmt.Errorf("%w: input %s offset %d", ErrRecordMismatch, ref.InputSHA256, ref.Offset)
	}
	return buf, nil
}

func (r Ref) validate() error {
	for _, h := range []string{r.InputSHA256, r.CollectorSHA256, r.RecordSHA256} {
		if !IsSHA256Hex(h) {
			return fmt.Errorf("%w: %w: hash", ErrInvalidRef, ErrInvalidHash)
		}
	}
	switch {
	case r.Offset < 0:
		return fmt.Errorf("%w: negative offset %d", ErrInvalidRef, r.Offset)
	case r.Length <= 0 || r.Length > MaxRecordLen:
		return fmt.Errorf("%w: length %d outside 1..%d", ErrInvalidRef, r.Length, MaxRecordLen)
	case r.Offset > math.MaxInt64-r.Length:
		return fmt.Errorf("%w: offset %d overflows", ErrInvalidRef, r.Offset)
	}
	return nil
}

// inputPath is safe to build from a hash only after IsSHA256Hex accepted it:
// 64 lowercase hex characters cannot name a parent directory.
func (s *Store) inputPath(sha string) string {
	return filepath.Join(s.root, "inputs", sha[:2], sha)
}

// IsSHA256Hex reports whether s is a SHA-256 in 64 lowercase hex characters,
// the only form the store accepts in a path.
func IsSHA256Hex(s string) bool {
	if len(s) != 2*sha256.Size {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // G304: dir is the parent of a store path built from a validated hash.
	if err != nil {
		return fmt.Errorf("evidence: open dir %q for sync: %w", dir, oserr.Inner(err))
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if err := errors.Join(syncErr, closeErr); err != nil {
		return fmt.Errorf("evidence: sync dir %q: %w", dir, oserr.Inner(err))
	}
	return nil
}

// OpenInput opens a stored input read-only, after it checks the bytes
// against sha. Read the input through the returned file, not by path: the
// check covers what this file holds, so an analysis of it is an analysis of
// the bytes that sha names. The caller closes the file.
func (s *Store) OpenInput(sha string) (_ *os.File, err error) {
	if !IsSHA256Hex(sha) {
		return nil, fmt.Errorf("%w: input hash", ErrInvalidHash)
	}
	f, err := os.Open(s.inputPath(sha)) //nolint:gosec // G304: hash validated above, as for Read.
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, sha)
	}
	if err != nil {
		return nil, fmt.Errorf("evidence: open input %s: %w", sha, oserr.Inner(err))
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, oserr.Inner(f.Close()))
		}
	}()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, fmt.Errorf("evidence: read stored input: %w", oserr.Inner(err))
	}
	if hex.EncodeToString(h.Sum(nil)) != sha {
		return nil, fmt.Errorf("%w: %s", ErrStoreCorrupt, sha)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("evidence: rewind stored input: %w", oserr.Inner(err))
	}
	return f, nil
}
