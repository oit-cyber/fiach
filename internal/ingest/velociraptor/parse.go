// Package velociraptor parses YARA hit rows exported from the Fiach
// collection artifact Custom.Fiach.YaraHits (format version 1).
//
// The artifact, not Velociraptor's yara() plugin, fixes the column names: it
// selects named columns from yara(), pslist() and hash(). The raw yara() hit
// fields are not documented, so this contract stays stable when they change.
// It is provisional until a fixture from a real server confirms it.
//
// Every row is hostile input. A row that breaks any rule is rejected whole,
// never repaired, and parsing continues with the next line.
package velociraptor

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/oit-cyber/fiach/internal/evidence"
)

// Limits on hostile input.
const (
	// MaxLineLen bounds one JSONL row, excluding its newline. A path at
	// MaxPathLen written as JSON \uXXXX escapes takes 6 bytes for each 3-byte
	// character, about 196 KB, so the limit must stay above that.
	MaxLineLen = 256 << 10
	// MaxRejections stops a parse whose input is mostly malformed: past this
	// point the file is not a collection, and listing every bad line only
	// costs memory.
	MaxRejections = 1000

	maxHostnameLen = 253
	// MaxPathLen bounds a file path in bytes. A Windows long path holds 32767
	// UTF-16 units, which is at most 98301 UTF-8 bytes. It equals
	// plan.MaxFilePathBytes: a test in cmd/fiach keeps the two in step.
	MaxPathLen = 98301
	// PIDs are 32-bit on Windows and Linux.
	maxPID = math.MaxUint32
)

// Process start times outside this range are rejected: no real process
// starts there, and time.Time.UnixNano overflows outside 1678..2262.
var (
	minStartTime = time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC)
	maxStartTime = time.Date(2201, 1, 1, 0, 0, 0, 0, time.UTC)
)

var (
	// ErrLineTooLong marks a rejected line above MaxLineLen.
	ErrLineTooLong = errors.New("velociraptor: line too long")
	// ErrTooManyRejections stops a parse whose input is mostly malformed.
	ErrTooManyRejections = errors.New("velociraptor: too many rejected lines")
	// ErrInvalidRow marks a row that parsed as JSON but breaks the contract.
	ErrInvalidRow = errors.New("velociraptor: invalid row")
)

var (
	clientIDPattern = regexp.MustCompile(`^C\.[0-9a-f]{16}$`)
	// Dot-separated labels of 1 to 63 characters, no empty label and no
	// leading or trailing hyphen. Underscore is allowed for NetBIOS-style
	// Windows names.
	hostnamePattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?)*$`)
	// YARA identifiers: a letter or underscore, then up to 127 word characters.
	rulePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
)

// TargetKind says what a hit points at.
type TargetKind int

// Target kinds.
const (
	TargetProcess TargetKind = iota + 1
	TargetFile
)

// Target is the exact thing a hit names. A process is exact only with its
// start time, because PIDs are reused; a file only with its hash.
type Target struct {
	Kind         TargetKind
	PID          int64
	ProcessStart time.Time // UTC
	FilePath     string
	FileSHA256   string
}

// Hit is one accepted YARA hit.
type Hit struct {
	// ClientID is empty for a hit from an offline collection.
	ClientID string
	// HostKey names the host for detect and policy: "client:" + ClientID, or
	// the key that ParseCollection was given.
	HostKey string
	FQDN    string
	Rule    string
	Target  Target
	Ref     evidence.Ref
}

// Rejection records one line that Parse refused. Err never holds bytes from
// the input: it names the rule and, at most, a column and a byte offset.
type Rejection struct {
	Line   int64
	Offset int64
	Err    error
}

// row is the version 1 column contract. Pointers tell a missing column from
// a zero value.
type row struct {
	ClientID         *string `json:"ClientId"`
	Fqdn             *string `json:"Fqdn"`
	Rule             *string `json:"Rule"`
	TargetKind       *string `json:"TargetKind"`
	Pid              *int64  `json:"Pid"`
	ProcessStartTime *string `json:"ProcessStartTime"`
	FilePath         *string `json:"FilePath"`
	FileSHA256       *string `json:"FileSHA256"`
}

// Parse reads JSONL rows from r, the stored input that in describes, and
// calls emit for each accepted hit in input order. It returns the rejected
// lines. It stops early when emit returns an error, when r fails, or at the
// first rejection past MaxRejections (with ErrTooManyRejections).
func Parse(r io.Reader, in evidence.Input, emit func(Hit) error) ([]Rejection, error) {
	return parse(r, in, "", emit)
}

// ParseCollection is Parse for the results of an offline collection. Its
// rows have no ClientId, because the collector ran with no server; each hit
// takes hostKey instead. A row that names a ClientId is rejected: the zip
// cannot prove that it came from that enrolled client.
func ParseCollection(r io.Reader, in evidence.Input, hostKey string, emit func(Hit) error) ([]Rejection, error) {
	if hostKey == "" {
		return nil, errors.New("velociraptor: offline parse needs a host key")
	}
	return parse(r, in, hostKey, emit)
}

// parse reads rows from a server export when hostKey is empty, otherwise from
// an offline collection.
func parse(r io.Reader, in evidence.Input, hostKey string, emit func(Hit) error) ([]Rejection, error) {
	return scanRows(r, in,
		func(line []byte) (Hit, error) { return parseRow(line, hostKey) },
		func(h Hit, ref evidence.Ref) Hit {
			ref.SourceIDs = []string{h.HostKey}
			h.Ref = ref
			return h
		},
		emit)
}

// scanRows is the line loop that every row parser shares. It reads JSONL
// lines from r, passes each to decode, and calls emit with each accepted row
// in input order, after attach has added the row's evidence ref (attach adds
// the SourceIDs, which only the caller knows). A line that decode refuses,
// or that is too long, becomes a Rejection and the loop goes on. It stops
// early when emit returns an error, when r fails, or at the first rejection
// past MaxRejections (with ErrTooManyRejections).
func scanRows[T any](
	r io.Reader,
	in evidence.Input,
	decode func(line []byte) (T, error),
	attach func(row T, ref evidence.Ref) T,
	emit func(T) error,
) ([]Rejection, error) {
	br := bufio.NewReaderSize(r, MaxLineLen+1)
	var (
		rejected []Rejection
		offset   int64
		lineNo   int64
	)
	reject := func(err error) error {
		if len(rejected) == MaxRejections {
			return ErrTooManyRejections
		}
		rejected = append(rejected, Rejection{Line: lineNo, Offset: offset, Err: err})
		return nil
	}

	for {
		line, size, readErr := readLine(br)
		if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, ErrLineTooLong) {
			return rejected, fmt.Errorf("velociraptor: read input: %w", readErr)
		}
		if size == 0 && errors.Is(readErr, io.EOF) {
			return rejected, nil
		}
		lineNo++

		var row T
		err := readErr
		if errors.Is(err, io.EOF) {
			err = nil // the last line had no newline
		}
		if err == nil {
			row, err = decode(line)
		}
		if err != nil {
			if rejErr := reject(err); rejErr != nil {
				return rejected, rejErr
			}
		} else {
			sum := sha256.Sum256(line)
			row = attach(row, evidence.Ref{
				InputSHA256:     in.SHA256,
				CollectorSHA256: in.CollectorSHA256,
				Offset:          offset,
				Length:          int64(len(line)),
				RecordSHA256:    hex.EncodeToString(sum[:]),
				Line:            lineNo,
			})
			if emitErr := emit(row); emitErr != nil {
				return rejected, emitErr
			}
		}

		offset += size
		if errors.Is(readErr, io.EOF) {
			return rejected, nil
		}
	}
}

// readLine returns the next line without its newline, and the number of input
// bytes it consumed, newline included. A line above MaxLineLen is consumed
// whole and returned as ErrLineTooLong, so the next call starts on the next
// line. At end of input without a newline it returns the line and io.EOF.
func readLine(br *bufio.Reader) (line []byte, size int64, err error) {
	chunk, err := br.ReadSlice('\n')
	size = int64(len(chunk))
	if errors.Is(err, bufio.ErrBufferFull) {
		for errors.Is(err, bufio.ErrBufferFull) {
			chunk, err = br.ReadSlice('\n')
			size += int64(len(chunk))
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, size, err
		}
		return nil, size, ErrLineTooLong
	}
	// The reader's buffer is MaxLineLen+1 bytes, so a line that reaches here
	// holds at most MaxLineLen bytes before its newline.
	return bytes.TrimSuffix(chunk, []byte("\n")), size, err
}

// knownColumns are the version 1 column names. Only these names may appear
// in an error message: any other name is input from the row's author.
var knownColumns = map[string]bool{
	"ClientId": true, "Fqdn": true, "Rule": true, "TargetKind": true,
	"Pid": true, "ProcessStartTime": true, "FilePath": true, "FileSHA256": true,
}

// decodeStrict decodes one JSONL row into dst, a struct of pointer members.
// A null member decodes to a nil pointer, the same as an absent one, so nulls
// are refused first. Only names in known may appear in an error message: any
// other name is input from the row's author.
func decodeStrict(line []byte, dst any, known map[string]bool) error {
	var members map[string]jsontext.Value
	if err := json.Unmarshal(line, &members); err != nil {
		return jsonError(err)
	}
	for name, v := range members {
		if v.Kind() == 'n' {
			if known[name] {
				return fmt.Errorf("%w: %s is null", ErrInvalidRow, name)
			}
			return fmt.Errorf("%w: unknown column", ErrInvalidRow)
		}
	}
	if err := json.Unmarshal(line, dst, json.RejectUnknownMembers(true)); err != nil {
		return jsonError(err)
	}
	return nil
}

// parseRow decodes and checks one row. encoding/json/v2 rejects duplicate
// names, invalid UTF-8, names in another case and trailing data by default;
// RejectUnknownMembers adds unknown columns. A nested value in a column fails
// on its type. Nesting depth is bounded by MaxLineLen and by json/v2's own
// depth limit, not by a check here.
func parseRow(line []byte, hostKey string) (Hit, error) {
	var rw row
	if err := decodeStrict(line, &rw, knownColumns); err != nil {
		return Hit{}, err
	}

	h := Hit{HostKey: hostKey}
	var err error
	if hostKey != "" {
		if rw.ClientID != nil {
			return Hit{}, fmt.Errorf("%w: ClientId in an offline row", ErrInvalidRow)
		}
	} else {
		if h.ClientID, err = required(rw.ClientID, "ClientId", clientIDPattern.MatchString); err != nil {
			return Hit{}, err
		}
		h.HostKey = "client:" + h.ClientID
	}
	if h.FQDN, err = required(rw.Fqdn, "Fqdn", validHostname); err != nil {
		return Hit{}, err
	}
	if h.Rule, err = required(rw.Rule, "Rule", rulePattern.MatchString); err != nil {
		return Hit{}, err
	}
	if rw.TargetKind == nil {
		return Hit{}, fmt.Errorf("%w: TargetKind missing", ErrInvalidRow)
	}
	switch *rw.TargetKind {
	case "process":
		h.Target, err = processTarget(rw)
	case "file":
		h.Target, err = fileTarget(rw)
	default:
		err = fmt.Errorf("%w: TargetKind not process or file", ErrInvalidRow)
	}
	if err != nil {
		return Hit{}, err
	}
	return h, nil
}

// jsonError reduces a json/v2 error to its byte offset. The full error can
// quote member names and values from the row.
func jsonError(err error) error {
	if syn, ok := errors.AsType[*jsontext.SyntacticError](err); ok {
		return fmt.Errorf("%w: not valid JSON at byte %d", ErrInvalidRow, syn.ByteOffset)
	}
	if sem, ok := errors.AsType[*json.SemanticError](err); ok {
		return fmt.Errorf("%w: column name or type not allowed at byte %d", ErrInvalidRow, sem.ByteOffset)
	}
	return fmt.Errorf("%w: not a JSON object", ErrInvalidRow)
}

func processTarget(rw row) (Target, error) {
	if rw.FilePath != nil || rw.FileSHA256 != nil {
		return Target{}, fmt.Errorf("%w: process row carries file columns", ErrInvalidRow)
	}
	if rw.Pid == nil || *rw.Pid <= 0 || *rw.Pid > maxPID {
		return Target{}, fmt.Errorf("%w: Pid missing or outside 1..%d", ErrInvalidRow, maxPID)
	}
	if rw.ProcessStartTime == nil {
		return Target{}, fmt.Errorf("%w: ProcessStartTime missing", ErrInvalidRow)
	}
	// The time.Parse error quotes its input, so it is not wrapped.
	start, err := time.Parse(time.RFC3339Nano, *rw.ProcessStartTime)
	if err != nil {
		return Target{}, fmt.Errorf("%w: ProcessStartTime not RFC 3339", ErrInvalidRow)
	}
	if start.Before(minStartTime) || !start.Before(maxStartTime) {
		return Target{}, fmt.Errorf("%w: ProcessStartTime outside 1970..2200", ErrInvalidRow)
	}
	return Target{Kind: TargetProcess, PID: *rw.Pid, ProcessStart: start.UTC()}, nil
}

func fileTarget(rw row) (Target, error) {
	if rw.Pid != nil || rw.ProcessStartTime != nil {
		return Target{}, fmt.Errorf("%w: file row carries process columns", ErrInvalidRow)
	}
	path, err := required(rw.FilePath, "FilePath", validPath)
	if err != nil {
		return Target{}, err
	}
	sum, err := required(rw.FileSHA256, "FileSHA256", evidence.IsSHA256Hex)
	if err != nil {
		return Target{}, err
	}
	return Target{Kind: TargetFile, FilePath: path, FileSHA256: sum}, nil
}

// required returns *v when it is present and valid.
func required(v *string, name string, valid func(string) bool) (string, error) {
	if v == nil {
		return "", fmt.Errorf("%w: %s missing", ErrInvalidRow, name)
	}
	if !valid(*v) {
		return "", fmt.Errorf("%w: %s invalid", ErrInvalidRow, name)
	}
	return *v, nil
}

func validHostname(s string) bool {
	return len(s) <= maxHostnameLen && hostnamePattern.MatchString(s)
}

// validPath accepts any path of 1 to MaxPathLen bytes with no NUL. A path is
// evidence, and attackers choose odd names on purpose: a right-to-left
// override that hides an extension, a newline, shell characters. Rejecting
// those would let a file name opt out of response. So the path is kept
// byte-exact, nothing here builds a file name or a command from it, and every
// display or log of it must escape it. NUL is refused because no file system
// allows it in a name, so a row that holds one is not a real path.
func validPath(s string) bool {
	return s != "" && len(s) <= MaxPathLen && strings.IndexByte(s, 0) < 0
}
