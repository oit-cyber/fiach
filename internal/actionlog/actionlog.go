// Package actionlog is the signed record of every response decision: an
// append-only JSONL file in which each entry carries the hash of the entry
// before it and an Ed25519 signature.
//
// The signed log is the authority. Any copy (the graph projection, a display)
// is unverified until it is checked against this file with Verify.
//
// One line is {"body":<body>,"hash":<hex>,"sig":<base64>}. The hash and the
// signature cover the body bytes exactly as stored, so the body is never
// re-encoded for verification.
//
// Limits a reader must know:
//   - A log cut at the end verifies without error. Export a Head at
//     intervals (change ticket, WORM storage) and pass it as the checkpoint.
//   - Open refuses a log that does not verify, including one with a torn last
//     line after a crash. A person inspects and repairs it; Fiach never
//     repairs its own evidence.
//   - The file is byte-exact: Verify refuses any line that is not the one
//     encoding Append writes, so the file hash identifies the log.
//   - One writer per file. Two processes appending would fork the chain;
//     Verify then fails closed.
package actionlog

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/oit-cyber/fiach/internal/evidence"
	"github.com/oit-cyber/fiach/internal/oserr"
)

// Kind says whether an entry records an action about to be sent or the
// outcome of one.
type Kind string

// Kinds.
const (
	KindProposal Kind = "proposal"
	KindIntent   Kind = "intent"
	KindResult   Kind = "result"
	// KindInit opens a log. It is allowed only as the first entry.
	KindInit Kind = "init"
)

// valid reports whether k is a kind Append writes and Verify accepts.
func (k Kind) valid() bool {
	return k == KindProposal || k == KindIntent || k == KindResult || k == KindInit
}

// MaxEntryBytes is the longest line, newline excluded.
const MaxEntryBytes = 64 << 10

// domain separates log hashes and signatures from every other use of the key.
const domain = "fiach/actionlog/v1/"

// genesis is the Prev of the first entry.
var genesis = strings.Repeat("0", 64)

var (
	// ErrMalformed means a line is not a well-formed entry.
	ErrMalformed = errors.New("actionlog: malformed entry")
	// ErrTampered means an entry does not match its hash or signature.
	ErrTampered = errors.New("actionlog: entry does not match its signature")
	// ErrChainBroken means an entry is valid alone but out of place: a gap,
	// a move or a copy.
	ErrChainBroken = errors.New("actionlog: chain broken")
	// ErrInitNotFirst means an init entry is not at seq 1.
	ErrInitNotFirst = errors.New("actionlog: init is not the first entry")
	// ErrCheckpointMissing means the log does not hold the checkpoint entry.
	ErrCheckpointMissing = errors.New("actionlog: checkpoint not in log")
)

// Head names one entry of the log: export it as a checkpoint.
type Head struct {
	Seq  uint64
	Hash string
}

// Entry is one verified entry.
type Entry struct {
	Seq     uint64
	Prev    string
	Hash    string
	Time    time.Time
	Kind    Kind
	Payload jsontext.Value
}

// VerifyOptions for Verify. The zero value checks the chain only.
type VerifyOptions struct {
	// Checkpoint, when Seq is not 0, must be an entry of the log.
	Checkpoint Head
	// Visit, when set, sees each entry after it is verified, in order. An
	// error from Visit stops Verify and is returned.
	Visit func(Entry) error
}

// body is the signed part of a line. Field order is the encoding order.
type body struct {
	Seq     uint64         `json:"seq"`
	Prev    string         `json:"prev"`
	Time    time.Time      `json:"time"`
	Kind    Kind           `json:"kind"`
	Payload jsontext.Value `json:"payload"`
}

type line struct {
	Body jsontext.Value `json:"body"`
	Hash string         `json:"hash"`
	Sig  string         `json:"sig"`
}

// Log is a log open for append. Its methods are safe for concurrent use.
type Log struct {
	mu     sync.Mutex
	f      *os.File
	key    ed25519.PrivateKey
	head   Head
	broken bool // a failed write may have left a torn line: refuse more
}

// Open verifies the log at path, creating an empty one if there is none,
// and opens it for append. A log that does not verify under key is refused
// and left unchanged.
func Open(path string, key ed25519.PrivateKey) (*Log, error) {
	// The public half must match the seed, or every entry would fail Verify
	// and the first Append would lock the log.
	if len(key) != ed25519.PrivateKeySize || !key.Equal(ed25519.NewKeyFromSeed(key.Seed())) {
		return nil, errors.New("actionlog: invalid signing key")
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600) //nolint:gosec // the path is operator configuration
	if err != nil {
		return nil, fmt.Errorf("actionlog: open %q: %w", path, oserr.Inner(err))
	}
	head, err := Verify(f, publicKey(key), VerifyOptions{})
	if err != nil {
		return nil, errors.Join(err, oserr.Inner(f.Close()))
	}
	if head.Seq == 0 {
		// A new file is durable only once its directory entry is.
		if err := syncDir(filepath.Dir(path)); err != nil {
			return nil, errors.Join(err, oserr.Inner(f.Close()))
		}
	}
	return &Log{f: f, key: key, head: head}, nil
}

// Append signs and writes one entry, then syncs the file. It returns the new
// head. at is the time of the event; payload is encoded as JSON.
func (l *Log) Append(kind Kind, at time.Time, payload any) (Head, error) {
	if !kind.valid() {
		return Head{}, errors.New("actionlog: unknown entry kind")
	}
	if at.IsZero() {
		return Head{}, errors.New("actionlog: zero entry time")
	}
	p, err := json.Marshal(payload, json.Deterministic(true))
	if err != nil {
		return Head{}, fmt.Errorf("actionlog: encode payload: %w", err)
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil || l.broken {
		return Head{}, errors.New("actionlog: log is closed or broken")
	}
	if kind == KindInit && l.head.Seq != 0 {
		return Head{}, ErrInitNotFirst
	}
	b, err := json.Marshal(body{Seq: l.head.Seq + 1, Prev: prevOf(l.head), Time: at.UTC(), Kind: kind, Payload: p}, json.Deterministic(true))
	if err != nil {
		return Head{}, fmt.Errorf("actionlog: encode entry: %w", err)
	}
	sum := entryHash(b)
	hash := hex.EncodeToString(sum[:])
	sig := ed25519.Sign(l.key, signed(b))

	out := encodeLine(b, hash, sig)
	if len(out) > MaxEntryBytes {
		return Head{}, fmt.Errorf("actionlog: entry of %d bytes is over %d", len(out), MaxEntryBytes)
	}
	out = append(out, '\n')

	if _, err := l.f.Write(out); err != nil {
		l.broken = true
		return Head{}, fmt.Errorf("actionlog: write: %w", oserr.Inner(err))
	}
	if err := l.f.Sync(); err != nil {
		l.broken = true
		return Head{}, fmt.Errorf("actionlog: sync: %w", oserr.Inner(err))
	}
	l.head = Head{Seq: l.head.Seq + 1, Hash: hash}
	return l.head, nil
}

// Close closes the file. Append after Close fails.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return oserr.Inner(err)
}

// Verify reads a whole log and checks every line: its form, its hash, its
// signature under pub, and its place in the chain. It returns the head. Error
// values name the line number and the rule, never log content.
func Verify(r io.Reader, pub ed25519.PublicKey, opts VerifyOptions) (Head, error) {
	if len(pub) != ed25519.PublicKeySize {
		return Head{}, errors.New("actionlog: invalid public key")
	}
	if opts.Checkpoint.Seq == 0 && opts.Checkpoint.Hash != "" {
		return Head{}, errors.New("actionlog: checkpoint has a hash but no seq")
	}
	br := bufio.NewReaderSize(r, MaxEntryBytes+1)
	var (
		head     Head
		reachedC = opts.Checkpoint.Seq == 0
	)
	for n := 1; ; n++ {
		raw, err := br.ReadSlice('\n')
		switch {
		case errors.Is(err, io.EOF) && len(raw) == 0:
			if !reachedC {
				return head, fmt.Errorf("%w: seq %d", ErrCheckpointMissing, opts.Checkpoint.Seq)
			}
			return head, nil
		case errors.Is(err, io.EOF):
			return head, fmt.Errorf("%w: line %d: no newline at end of log", ErrMalformed, n)
		case errors.Is(err, bufio.ErrBufferFull):
			return head, fmt.Errorf("%w: line %d: over %d bytes", ErrMalformed, n, MaxEntryBytes)
		case err != nil:
			return head, fmt.Errorf("actionlog: read: %w", oserr.Inner(err))
		}

		e, err := verifyLine(raw[:len(raw)-1], pub)
		if err != nil {
			return head, fmt.Errorf("%w (line %d)", err, n)
		}
		if e.Seq != head.Seq+1 || e.Prev != prevOf(head) {
			return head, fmt.Errorf("%w: line %d: seq or prev does not follow the entry before", ErrChainBroken, n)
		}
		if e.Kind == KindInit && e.Seq != 1 {
			return head, fmt.Errorf("%w: line %d", ErrInitNotFirst, n)
		}
		if e.Seq == opts.Checkpoint.Seq {
			if e.Hash != opts.Checkpoint.Hash {
				return head, fmt.Errorf("%w: seq %d has another hash", ErrCheckpointMissing, e.Seq)
			}
			reachedC = true
		}
		if opts.Visit != nil {
			if err := opts.Visit(e); err != nil {
				return head, err
			}
		}
		head = Head{Seq: e.Seq, Hash: e.Hash}
	}
}

// verifyLine checks one line alone: form, hash and signature.
func verifyLine(raw []byte, pub ed25519.PublicKey) (Entry, error) {
	var ln line
	if err := json.Unmarshal(raw, &ln, json.RejectUnknownMembers(true)); err != nil {
		return Entry{}, fmt.Errorf("%w: not a log line", ErrMalformed)
	}
	if !evidence.IsSHA256Hex(ln.Hash) || len(ln.Body) == 0 {
		return Entry{}, fmt.Errorf("%w: missing body or hash", ErrMalformed)
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(ln.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return Entry{}, fmt.Errorf("%w: signature is not %d bytes of base64", ErrMalformed, ed25519.SignatureSize)
	}
	// JSON decoding accepts other spacing, member order and escapes around
	// the signed body. The log must stay byte-exact, so the line must be the
	// one encoding that Append writes.
	if !bytes.Equal(raw, encodeLine(ln.Body, ln.Hash, sig)) {
		return Entry{}, fmt.Errorf("%w: line is not in canonical form", ErrMalformed)
	}
	sum := entryHash(ln.Body)
	hash := hex.EncodeToString(sum[:])
	if hash != ln.Hash {
		return Entry{}, fmt.Errorf("%w: hash", ErrTampered)
	}
	if !ed25519.Verify(pub, signed(ln.Body), sig) {
		return Entry{}, fmt.Errorf("%w: signature", ErrTampered)
	}

	// The body is signed, so it was written by Fiach; it is still checked,
	// because a signing defect must not become a silent pass.
	var b body
	if err := json.Unmarshal(ln.Body, &b, json.RejectUnknownMembers(true)); err != nil {
		return Entry{}, fmt.Errorf("%w: body", ErrMalformed)
	}
	if b.Seq == 0 || (b.Prev != genesis && !evidence.IsSHA256Hex(b.Prev)) || b.Time.IsZero() ||
		!b.Kind.valid() || len(b.Payload) == 0 {
		return Entry{}, fmt.Errorf("%w: body field missing or invalid", ErrMalformed)
	}
	return Entry{Seq: b.Seq, Prev: b.Prev, Hash: hash, Time: b.Time, Kind: b.Kind, Payload: b.Payload}, nil
}

// encodeLine is the one encoding of a line, newline excluded. Append writes
// it and Verify requires it.
func encodeLine(body []byte, hash string, sig []byte) []byte {
	out := make([]byte, 0, len(body)+200)
	out = append(out, `{"body":`...)
	out = append(out, body...)
	out = append(out, `,"hash":"`+hash+`","sig":"`+base64.StdEncoding.EncodeToString(sig)+`"}`...)
	return out
}

// bodyOf returns the body bytes of a line.
func bodyOf(raw []byte) ([]byte, error) {
	var ln line
	if err := json.Unmarshal(bytes.TrimSuffix(raw, []byte("\n")), &ln, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("%w: not a log line", ErrMalformed)
	}
	return ln.Body, nil
}

// publicKey is the public half of a private key; the standard library stores
// it in the last 32 bytes.
func publicKey(k ed25519.PrivateKey) ed25519.PublicKey {
	return ed25519.PublicKey(k[ed25519.SeedSize:])
}

func entryHash(b []byte) [sha256.Size]byte { return sha256.Sum256(signed(b)) }

func signed(b []byte) []byte { return append([]byte(domain), b...) }

func prevOf(h Head) string {
	if h.Seq == 0 {
		return genesis
	}
	return h.Hash
}

// LoadKey reads a hex Ed25519 seed from path. The file must not be readable
// or writable by group or others.
//
// Temporary for slice 1: the key moves to lugh-keychain (TPM or HSM) so that
// it never sits in a file.
func LoadKey(path string) (ed25519.PrivateKey, error) {
	f, err := os.Open(path) //nolint:gosec // the path is operator configuration
	if err != nil {
		return nil, fmt.Errorf("actionlog: key %q: %w", path, oserr.Inner(err))
	}
	defer f.Close() //nolint:errcheck // read-only file
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("actionlog: key %q: %w", path, oserr.Inner(err))
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("actionlog: key file is open to group or others")
	}
	b, err := io.ReadAll(io.LimitReader(f, 1024))
	if err != nil {
		return nil, fmt.Errorf("actionlog: key %q: %w", path, oserr.Inner(err))
	}
	seed, err := hex.DecodeString(strings.TrimSuffix(string(b), "\n"))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("actionlog: key file is not %d bytes of hex", ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // the directory of the configured log path
	if err != nil {
		return fmt.Errorf("actionlog: sync dir %q: %w", dir, oserr.Inner(err))
	}
	if err := errors.Join(d.Sync(), d.Close()); err != nil {
		return fmt.Errorf("actionlog: sync dir %q: %w", dir, oserr.Inner(err))
	}
	return nil
}
