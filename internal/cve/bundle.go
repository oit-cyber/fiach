// Package cve builds, verifies and reads the signed CVE bundle.
//
// The release machine runs Build over a cvelistV5 checkout. The release key
// signs the file. On site, Open verifies the signature and Each streams the
// records. The bundle is hostile input on site: every limit below is a
// refusal and never a truncation, and no error carries record bytes.
package cve

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/oit-cyber/fiach/internal/oserr"
	"github.com/oit-cyber/fiach/internal/sshsig"
)

const (
	// Format names the bundle layout. The end record carries it.
	Format = "fiach.cve.v1"
	// Namespace is the SSHSIG namespace of the bundle signature.
	Namespace = "fiach-cve@oit-cyber"
	// MaxBundleBytes limits the file and the decompressed stream.
	MaxBundleBytes = 2 << 30
	// MaxRecordBytes limits one JSON line and one cvelistV5 file.
	MaxRecordBytes = 4 << 20
)

// The limits are variables only so that a test can lower them.
var maxBundleBytes int64 = MaxBundleBytes

var (
	// ErrFormat means the bundle is not the one strict layout.
	ErrFormat = errors.New("cve: malformed bundle")
	// ErrLimit means a size limit was exceeded.
	ErrLimit = errors.New("cve: size limit exceeded")
	// ErrDigest means the file read by Each differs from the file that Open
	// verified.
	ErrDigest = errors.New("cve: file changed after verification")
)

// Version is one version or range of an affected entry, as in CVE JSON 5.
type Version struct {
	Version         string   `json:"version,omitempty"`
	Status          string   `json:"status,omitempty"`
	LessThan        string   `json:"lessThan,omitempty"`
	LessThanOrEqual string   `json:"lessThanOrEqual,omitempty"`
	VersionType     string   `json:"versionType,omitempty"`
	Changes         []Change `json:"changes,omitempty"`
}

// Change marks a status change inside a range, such as a fix.
type Change struct {
	At     string `json:"at,omitempty"`
	Status string `json:"status,omitempty"`
}

// Affected is one entry of an `affected` array, kept verbatim. Source is
// "cna" or the shortName of the ADP that listed the entry.
type Affected struct {
	Source        string    `json:"source"`
	Vendor        string    `json:"vendor,omitempty"`
	Product       string    `json:"product,omitempty"`
	DefaultStatus string    `json:"defaultStatus,omitempty"`
	CPEs          []string  `json:"cpes,omitempty"`
	Versions      []Version `json:"versions,omitempty"`
}

// Record is one CVE with its affected entries and remediation text.
type Record struct {
	ID          string     `json:"id"`
	Published   string     `json:"published,omitempty"`
	Affected    []Affected `json:"affected,omitempty"`
	Solutions   []string   `json:"solutions,omitempty"`
	Workarounds []string   `json:"workarounds,omitempty"`
	References  []string   `json:"references,omitempty"`
}

// End is the last line of a bundle. Unparsed counts the cvelistV5 files that
// Build rejected, so a consumer can say that the data is incomplete.
type End struct {
	End      string `json:"end"`
	Records  int    `json:"records"`
	Commit   string `json:"commit"`
	Date     string `json:"date"`
	Unparsed int    `json:"unparsed"`
}

// endPrefix starts the end record. A Record line starts with `{"id"`, so the
// prefix tells the two apart without a second parse.
var endPrefix = []byte(`{"end":`)

// Bundle is a verified bundle file. It is not safe for concurrent use.
type Bundle struct {
	f      *os.File
	digest [sha512.Size]byte
	// sha256 is the hex SHA-256 of the same bytes that the signature check read.
	sha256 string
}

// Open opens path once, streams it through sshsig.VerifyReader under
// Namespace and keeps the SHA-512 that it read. It refuses a file that is
// not regular or is larger than MaxBundleBytes.
func Open(path string, sig []byte, release ed25519.PublicKey) (*Bundle, error) {
	f, err := os.Open(path) //nolint:gosec // the operator names the bundle
	if err != nil {
		return nil, fmt.Errorf("cve: open bundle %q: %w", path, oserr.Inner(err))
	}
	b := &Bundle{f: f}
	fail := func(err error) (*Bundle, error) {
		return nil, errors.Join(err, oserr.Inner(f.Close()))
	}
	st, err := f.Stat()
	if err != nil {
		return fail(fmt.Errorf("cve: stat bundle %q: %w", path, oserr.Inner(err)))
	}
	if !st.Mode().IsRegular() {
		return fail(fmt.Errorf("%w: bundle is not a regular file", ErrFormat))
	}
	if st.Size() > maxBundleBytes {
		return fail(fmt.Errorf("%w: bundle file is larger than %d bytes", ErrLimit, maxBundleBytes))
	}
	// The SHA-256 comes from the bytes that the verifier reads, so it names the
	// verified bytes and not a second read of the file.
	h := sha256.New()
	b.digest, err = sshsig.VerifyReader(sig, release, Namespace, io.TeeReader(&capReader{r: f, left: maxBundleBytes, what: "bundle file"}, h))
	if err != nil {
		return fail(err)
	}
	b.sha256 = hex.EncodeToString(h.Sum(nil))
	return b, nil
}

// SHA256 returns the lowercase hex SHA-256 of the bundle file bytes that Open
// verified. Two bundles of one commit can differ, so a consumer that stores a
// result of this bundle names the bundle by this digest and not by its commit.
func (b *Bundle) SHA256() string { return b.sha256 }

// Close closes the bundle file.
func (b *Bundle) Close() error { return b.f.Close() }

// Each streams every record to fn, in file order, and returns the end record.
//
// Each reads the file again from the start and hashes it as it reads. It
// knows whether the digest matches only at EOF, so it calls fn before it
// knows that the bytes are the bytes that Open verified. A caller must not
// act on any record until Each returns nil: collect in memory, then write.
//
// Each fails if the digest differs from the one that Open kept, if the end
// record is missing, repeated or not last, if its count differs from the
// number of records, or if fn returns an error.
func (b *Bundle) Each(fn func(Record) error) (End, error) {
	if _, err := b.f.Seek(0, io.SeekStart); err != nil {
		return End{}, fmt.Errorf("cve: rewind bundle: %w", oserr.Inner(err))
	}
	h := sha512.New()
	raw := &capReader{r: io.TeeReader(b.f, h), left: maxBundleBytes, what: "bundle file"}
	end, err := eachLine(raw, fn)
	if err != nil {
		return End{}, err
	}
	// gzip stops at the end of its stream. Hash what is left, so the digest
	// covers the whole file.
	if _, err := io.Copy(io.Discard, raw); err != nil {
		return End{}, oserr.Inner(err)
	}
	var got [sha512.Size]byte
	h.Sum(got[:0])
	if got != b.digest {
		return End{}, fmt.Errorf("%w: SHA-512 differs from the verified file", ErrDigest)
	}
	return end, nil
}

// eachLine decompresses raw and reads the strict line layout: records, then
// one end record, then EOF.
func eachLine(raw io.Reader, fn func(Record) error) (End, error) {
	zr, err := gzip.NewReader(raw)
	if err != nil {
		return End{}, gzipError(err, 0)
	}
	defer zr.Close() //nolint:errcheck // the decompressor holds no resource
	br := bufio.NewReaderSize(&capReader{r: zr, left: maxBundleBytes, what: "decompressed bundle"}, 64<<10)

	var (
		buf     []byte
		records int
		end     End
		sawEnd  bool
	)
	for n := 1; ; n++ {
		line, err := readLine(br, &buf)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return End{}, lineError(err, n)
		}
		if sawEnd {
			return End{}, fmt.Errorf("%w: line %d: end record is not last", ErrFormat, n)
		}
		if bytes.HasPrefix(line, endPrefix) {
			if err := json.Unmarshal(line, &end, json.RejectUnknownMembers(true)); err != nil {
				return End{}, fmt.Errorf("%w: line %d: end record invalid at byte %d", ErrFormat, n, offset(err))
			}
			if end.End != Format || end.Records < 0 || end.Unparsed < 0 {
				return End{}, fmt.Errorf("%w: line %d: end record names another format or a negative count", ErrFormat, n)
			}
			if err := checkMeta(end.Commit, end.Date); err != nil {
				return End{}, fmt.Errorf("line %d: %w", n, err)
			}
			sawEnd = true
			continue
		}
		var rec Record
		if err := json.Unmarshal(line, &rec, json.RejectUnknownMembers(true)); err != nil {
			return End{}, fmt.Errorf("%w: line %d: record invalid at byte %d", ErrFormat, n, offset(err))
		}
		if !idPattern.MatchString(rec.ID) {
			return End{}, fmt.Errorf("%w: line %d: record ID is not a CVE ID", ErrFormat, n)
		}
		records++
		if err := fn(rec); err != nil {
			return End{}, err
		}
	}
	if !sawEnd {
		return End{}, fmt.Errorf("%w: end record missing", ErrFormat)
	}
	if end.Records != records {
		return End{}, fmt.Errorf("%w: end record counts %d records and the bundle holds %d", ErrFormat, end.Records, records)
	}
	return end, nil
}

var (
	errUnterminated = errors.New("last line has no newline")
	errEmptyLine    = errors.New("empty line")
	errLineTooLong  = errors.New("line too long")
)

// readLine returns the next line without its newline. The slice is valid
// until the next call. It returns io.EOF only at a clean end.
func readLine(br *bufio.Reader, buf *[]byte) ([]byte, error) {
	*buf = (*buf)[:0]
	for {
		chunk, err := br.ReadSlice('\n')
		*buf = append(*buf, chunk...)
		if len(*buf) > MaxRecordBytes+1 {
			return nil, errLineTooLong
		}
		switch {
		case err == nil:
			line := (*buf)[:len(*buf)-1]
			if len(line) == 0 {
				return nil, errEmptyLine
			}
			return line, nil
		case errors.Is(err, bufio.ErrBufferFull):
		case errors.Is(err, io.EOF):
			if len(*buf) == 0 {
				return nil, io.EOF
			}
			return nil, errUnterminated
		default:
			return nil, err
		}
	}
}

// lineError names the rule and the line number, never the line.
func lineError(err error, n int) error {
	switch {
	case errors.Is(err, errLineTooLong):
		return fmt.Errorf("%w: line %d is longer than %d bytes", ErrLimit, n, MaxRecordBytes)
	case errors.Is(err, ErrLimit):
		return err
	case errors.Is(err, errEmptyLine), errors.Is(err, errUnterminated):
		return fmt.Errorf("%w: line %d: %w", ErrFormat, n, err)
	}
	return gzipError(err, n)
}

// gzipError reports a read failure from the file or the decompressor. A
// failure of the file itself is an I/O error and not a format error.
func gzipError(err error, n int) error {
	if errors.Is(err, ErrLimit) {
		return err
	}
	if pe, ok := errors.AsType[*fs.PathError](err); ok {
		return fmt.Errorf("cve: read bundle: %w", oserr.Inner(pe))
	}
	// flate errors hold an offset and no input bytes, so the rule is named
	// here and the error value is dropped.
	return fmt.Errorf("%w: gzip stream invalid near line %d", ErrFormat, n)
}

// offset returns the byte offset of a JSON error, or 0.
func offset(err error) int64 {
	if syn, ok := errors.AsType[*jsontext.SyntacticError](err); ok {
		return syn.ByteOffset
	}
	if sem, ok := errors.AsType[*json.SemanticError](err); ok {
		return sem.ByteOffset
	}
	return 0
}

// capReader refuses to deliver more than left bytes. It fails with ErrLimit
// instead of ending the stream, so a limit never looks like a short file.
type capReader struct {
	r    io.Reader
	left int64
	what string
}

func (c *capReader) Read(p []byte) (int, error) {
	if c.left <= 0 {
		// Read one byte to tell "exactly at the limit" from "over it".
		var one [1]byte
		n, err := c.r.Read(one[:])
		if n > 0 {
			return 0, fmt.Errorf("%w: %s is larger than %d bytes", ErrLimit, c.what, maxBundleBytes)
		}
		return 0, err
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}
