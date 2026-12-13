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
	// ErrCollectorMismatch means an input's recorded provenance differs.
	ErrCollectorMismatch = errors.New("evidence: input already recorded with a different collector hash")
)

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
// that names the collector binary which produced it.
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
			return nil, fmt.Errorf("evidence: create %s: %w", dir, err)
		}
	}
	return &Store{root: root, maxSize: maxSize}, nil
}

// Put stores r and records the SHA-256 of the collector that produced it.
// Storing the same bytes again is a no-op, unless the collector differs: the
// same input cannot have two provenances, so that is refused.
func (s *Store) Put(r io.Reader, collectorSHA256 string) (in Input, err error) {
	if !IsSHA256Hex(collectorSHA256) {
		return Input{}, fmt.Errorf("%w: collector %q", ErrInvalidHash, collectorSHA256)
	}

	tmp, err := os.CreateTemp(filepath.Join(s.root, "tmp"), "put-*")
	if err != nil {
		return Input{}, fmt.Errorf("evidence: temp file: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() {
		// Once renamed into place the temp path is gone, so this removes
		// only a file that a failed Put left behind.
		if rmErr := os.Remove(tmpPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) && err == nil {
			err = fmt.Errorf("evidence: remove temp file: %w", rmErr)
		}
	}()

	h := sha256.New()
	// One byte past the limit is enough to tell "at the limit" from "over".
	n, copyErr := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r, s.maxSize+1))
	syncErr := tmp.Sync()
	closeErr := tmp.Close()
	switch {
	case copyErr != nil:
		return Input{}, fmt.Errorf("evidence: read input: %w", copyErr)
	case n > s.maxSize:
		return Input{}, fmt.Errorf("%w: more than %d bytes", ErrTooLarge, s.maxSize)
	case syncErr != nil:
		return Input{}, fmt.Errorf("evidence: sync temp file: %w", syncErr)
	case closeErr != nil:
		return Input{}, fmt.Errorf("evidence: close temp file: %w", closeErr)
	}

	in = Input{SHA256: hex.EncodeToString(h.Sum(nil)), CollectorSHA256: collectorSHA256, Size: n}
	dest := s.inputPath(in.SHA256)
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return Input{}, fmt.Errorf("evidence: create input dir: %w", err)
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
		return false, fmt.Errorf("evidence: make %s read-only: %w", filepath.Base(dest), err)
	}
	switch err := os.Link(tmpPath, dest); {
	case errors.Is(err, os.ErrExist):
		return true, nil
	case err != nil:
		return false, fmt.Errorf("evidence: link %s into place: %w", filepath.Base(dest), err)
	}
	return false, syncDir(filepath.Dir(dest))
}

// verifyStored rehashes a stored input. It runs only when an identical input
// is stored again, which is rare enough that the full read is cheap.
func verifyStored(path, wantSHA string) (err error) {
	f, err := os.Open(path) //nolint:gosec // G304: path built by inputPath from a computed hash.
	if err != nil {
		return fmt.Errorf("evidence: open stored input: %w", err)
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("evidence: close stored input: %w", closeErr)
		}
	}()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("evidence: read stored input: %w", err)
	}
	if hex.EncodeToString(h.Sum(nil)) != wantSHA {
		return fmt.Errorf("%w: %s", ErrStoreCorrupt, wantSHA)
	}
	return nil
}

// recordCollector writes the collector hash for an input the first time, and
// refuses a different hash later. The record is written in full to a temp
// file and published with Link, so a crash or a concurrent Put can never
// observe an empty or partial record at the final path.
func (s *Store) recordCollector(inputSHA, collectorSHA string) (err error) {
	recorded, err := s.Collector(inputSHA)
	if err == nil {
		return checkCollector(inputSHA, recorded, collectorSHA)
	}
	if !errors.Is(err, ErrNotFound) {
		return err
	}

	tmp, err := os.CreateTemp(filepath.Join(s.root, "tmp"), "collector-*")
	if err != nil {
		return fmt.Errorf("evidence: temp collector record: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() {
		if rmErr := os.Remove(tmpPath); rmErr != nil && err == nil {
			err = fmt.Errorf("evidence: remove temp collector record: %w", rmErr)
		}
	}()
	_, writeErr := tmp.WriteString(collectorSHA)
	syncErr := tmp.Sync()
	closeErr := tmp.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return fmt.Errorf("evidence: write collector record: %w", err)
	}
	existed, err := publish(tmpPath, s.inputPath(inputSHA)+".collector")
	if err != nil || !existed {
		return err
	}
	// A concurrent Put published first. Its record is complete, so one
	// comparison settles it.
	recorded, err = s.Collector(inputSHA)
	if err != nil {
		return err
	}
	return checkCollector(inputSHA, recorded, collectorSHA)
}

// Collector returns the collector hash recorded for an input, or
// ErrNotFound when the input has no record.
func (s *Store) Collector(inputSHA string) (string, error) {
	// The error omits inputSHA: it is caller input and may be hostile.
	if !IsSHA256Hex(inputSHA) {
		return "", fmt.Errorf("%w: input hash", ErrInvalidHash)
	}
	//nolint:gosec // G304: inputSHA is 64 lowercase hex (checked above), so
	// the path cannot leave the store.
	b, err := os.ReadFile(s.inputPath(inputSHA) + ".collector")
	if errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("%w: %s", ErrNotFound, inputSHA)
	}
	if err != nil {
		return "", fmt.Errorf("evidence: input %s: read collector record: %w", inputSHA, err)
	}
	return string(b), nil
}

func checkCollector(inputSHA, recorded, want string) error {
	if recorded != want {
		return fmt.Errorf("%w: input %s recorded %q, not %q", ErrCollectorMismatch, inputSHA, recorded, want)
	}
	return nil
}

// Read returns the record bytes that ref points at, after checking them
// against ref.RecordSHA256 and the recorded collector.
func (s *Store) Read(ref Ref) (_ []byte, err error) {
	if err := ref.validate(); err != nil {
		return nil, err
	}

	recorded, err := s.Collector(ref.InputSHA256)
	if err != nil {
		return nil, err
	}
	if err := checkCollector(ref.InputSHA256, recorded, ref.CollectorSHA256); err != nil {
		return nil, err
	}

	f, err := os.Open(s.inputPath(ref.InputSHA256)) //nolint:gosec // G304: hash validated above, as for ReadFile.
	if err != nil {
		return nil, fmt.Errorf("evidence: open input %s: %w", ref.InputSHA256, err)
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("evidence: close input: %w", closeErr)
		}
	}()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("evidence: stat input: %w", err)
	}
	if ref.Offset+ref.Length > fi.Size() {
		return nil, fmt.Errorf("%w: bytes %d+%d past end of %d-byte input", ErrInvalidRef, ref.Offset, ref.Length, fi.Size())
	}

	buf := make([]byte, ref.Length)
	if _, err := f.ReadAt(buf, ref.Offset); err != nil {
		return nil, fmt.Errorf("evidence: read record: %w", err)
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
			return fmt.Errorf("%w: %w: %q", ErrInvalidRef, ErrInvalidHash, h)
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
		return fmt.Errorf("evidence: open dir for sync: %w", err)
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if err := errors.Join(syncErr, closeErr); err != nil {
		return fmt.Errorf("evidence: sync dir %s: %w", dir, err)
	}
	return nil
}

// OpenInput opens a stored input read-only, after it checks the bytes
// against sha. Read the input through the returned file, not by path: the
// check covers what this file holds, so an analysis of it is an analysis of
// the bytes that sha names. The caller closes the file.
func (s *Store) OpenInput(sha string) (_ *os.File, err error) {
	if !IsSHA256Hex(sha) {
		return nil, fmt.Errorf("%w: input %q", ErrInvalidHash, sha)
	}
	f, err := os.Open(s.inputPath(sha)) //nolint:gosec // G304: hash validated above, as for Read.
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, sha)
	}
	if err != nil {
		return nil, fmt.Errorf("evidence: open input %s: %w", sha, err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, f.Close())
		}
	}()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, fmt.Errorf("evidence: read stored input: %w", err)
	}
	if hex.EncodeToString(h.Sum(nil)) != sha {
		return nil, fmt.Errorf("%w: %s", ErrStoreCorrupt, sha)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("evidence: rewind stored input: %w", err)
	}
	return f, nil
}
