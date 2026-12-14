package velociraptor

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/oit-cyber/fiach/internal/evidence"
)

var testInput = evidence.Input{
	SHA256:          strings.Repeat("1", 64),
	CollectorSHA256: strings.Repeat("2", 64),
}

// parseAll runs Parse and collects every hit.
func parseAll(t *testing.T, data []byte) ([]Hit, []Rejection, error) {
	t.Helper()
	var hits []Hit
	rej, err := Parse(bytes.NewReader(data), testInput, func(h Hit) error {
		hits = append(hits, h)
		return nil
	})
	return hits, rej, err
}

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestParse_Fixture(t *testing.T) {
	data, err := os.ReadFile("testdata/yarahits_v1.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	hits, rej, err := parseAll(t, data)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(rej) != 0 {
		t.Fatalf("rejections: %+v", rej)
	}
	if len(hits) != 3 {
		t.Fatalf("got %d hits, want 3", len(hits))
	}

	p := hits[0]
	if p.HostKey != "client:C.0a1b2c3d4e5f6071" || p.FQDN != "ws-eng-01.plant.example" || p.Rule != "Fiach_Test_Loader_Memory" {
		t.Errorf("hit 0 identity = %+v", p)
	}
	wantStart := time.Date(2026, 12, 10, 22, 14, 5, 123456000, time.UTC)
	if p.Target.Kind != TargetProcess || p.Target.PID != 4312 || !p.Target.ProcessStart.Equal(wantStart) {
		t.Errorf("hit 0 target = %+v", p.Target)
	}

	f := hits[1].Target
	if f.Kind != TargetFile || f.FilePath != `C:\Users\Public\update.exe` || f.FileSHA256 != "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08" {
		t.Errorf("hit 1 target = %+v", f)
	}

	// A start time with an offset is normalised to UTC.
	if got := hits[2].Target.ProcessStart; got.Location() != time.UTC || got.Hour() != 15 {
		t.Errorf("hit 2 start = %v, want 15:02:03 UTC", got)
	}
}

// Every Ref must point at the exact bytes of its own line, so evidence.Read
// can return them later.
func TestParse_RefsPointAtTheirLine(t *testing.T) {
	data, err := os.ReadFile("testdata/yarahits_v1.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	hits, _, err := parseAll(t, data)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
	for i, h := range hits {
		r := h.Ref
		if r.InputSHA256 != testInput.SHA256 || r.CollectorSHA256 != testInput.CollectorSHA256 {
			t.Errorf("hit %d: ref names the wrong input: %+v", i, r)
		}
		rec := data[r.Offset : r.Offset+r.Length]
		if !bytes.Equal(rec, lines[i]) {
			t.Errorf("hit %d: ref bytes = %q, want line %d", i, rec, i+1)
		}
		if r.RecordSHA256 != hexSum(rec) {
			t.Errorf("hit %d: RecordSHA256 does not hash the referenced bytes", i)
		}
		if r.Line != int64(i+1) {
			t.Errorf("hit %d: Line = %d, want %d", i, r.Line, i+1)
		}
	}
}

const goodProcess = `{"ClientId":"C.0a1b2c3d4e5f6071","Fqdn":"h.example","Rule":"R1","TargetKind":"process","Pid":10,"ProcessStartTime":"2026-12-10T22:14:05Z"}`
const goodFile = `{"ClientId":"C.0a1b2c3d4e5f6071","Fqdn":"h.example","Rule":"R1","TargetKind":"file","FilePath":"/tmp/x","FileSHA256":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}`

// Each malformed record is rejected, with its line, and the good record that
// follows it is still parsed: one bad line must not hide the rest.
func TestParse_RejectsMalformedRecords(t *testing.T) {
	cases := map[string]string{
		"not json":                 `{"ClientId":`,
		"invalid utf-8":            strings.Replace(goodProcess, "h.example", "h.\xff.example", 1),
		"duplicate key":            strings.Replace(goodProcess, `"Pid":10`, `"Pid":10,"Pid":11`, 1),
		"key in other case":        strings.Replace(goodProcess, `"Pid"`, `"pid"`, 1),
		"unknown member":           strings.Replace(goodProcess, `"Pid":10`, `"Pid":10,"Extra":1`, 1),
		"nested value in string":   strings.Replace(goodProcess, `"R1"`, strings.Repeat("[", 64)+strings.Repeat("]", 64), 1),
		"null in other kind field": strings.Replace(goodProcess, `"Pid":10`, `"Pid":10,"FilePath":null`, 1),
		"null in own field":        strings.Replace(goodFile, `"/tmp/x"`, `null`, 1),
		"pid above uint32":         strings.Replace(goodProcess, `"Pid":10`, `"Pid":4294967296`, 1),
		"start time before 1970":   strings.Replace(goodProcess, `2026-12-10`, `1969-12-31`, 1),
		"start time after 2200":    strings.Replace(goodProcess, `2026-12-10`, `2201-01-01`, 1),
		"hostname empty label":     strings.Replace(goodProcess, `"h.example"`, `"h..example"`, 1),
		"hostname label too long":  strings.Replace(goodProcess, `"h.example"`, `"`+strings.Repeat("a", 64)+`.example"`, 1),
		"negative pid":             strings.Replace(goodProcess, `"Pid":10`, `"Pid":-10`, 1),
		"zero pid":                 strings.Replace(goodProcess, `"Pid":10`, `"Pid":0`, 1),
		"fractional pid":           strings.Replace(goodProcess, `"Pid":10`, `"Pid":10.5`, 1),
		"missing pid":              strings.Replace(goodProcess, `"Pid":10,`, ``, 1),
		"missing start time":       strings.Replace(goodProcess, `,"ProcessStartTime":"2026-12-10T22:14:05Z"`, ``, 1),
		"bad start time":           strings.Replace(goodProcess, `2026-12-10T22:14:05Z`, `yesterday`, 1),
		"process with file field":  strings.Replace(goodProcess, `"Pid":10`, `"Pid":10,"FilePath":"/x"`, 1),
		"file missing hash":        strings.Replace(goodFile, `,"FileSHA256":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"`, ``, 1),
		"file hash not hex":        strings.Replace(goodFile, `9f86d081`, `9F86D081`, 1),
		"file path with nul":       strings.Replace(goodFile, `/tmp/x`, `/tmp/\u0000x`, 1),
		"unknown target kind":      strings.Replace(goodProcess, `"process"`, `"registry"`, 1),
		"bad client id":            strings.Replace(goodProcess, `C.0a1b2c3d4e5f6071`, `C.0a1b; rm -rf /`, 1),
		"empty rule":               strings.Replace(goodProcess, `"R1"`, `""`, 1),
		"rule with odd characters": strings.Replace(goodProcess, `"R1"`, `"R1 OR 1=1"`, 1),
		"empty hostname":           strings.Replace(goodProcess, `"h.example"`, `""`, 1),
		"top level array":          `[` + goodProcess + `]`,
		"blank line":               ``,
		"two values on one line":   goodProcess + goodProcess,
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			data := []byte(bad + "\n" + goodFile + "\n")
			hits, rej, err := parseAll(t, data)
			if err != nil {
				t.Fatalf("Parse aborted: %v", err)
			}
			if len(rej) != 1 || rej[0].Line != 1 || rej[0].Offset != 0 {
				t.Fatalf("rejections = %+v, want exactly line 1 at offset 0", rej)
			}
			if len(hits) != 1 || hits[0].Ref.Line != 2 {
				t.Fatalf("hits = %+v, want the good record on line 2", hits)
			}
		})
	}
	// Positive control: both template records parse, so each rejection above
	// comes from its own change.
	hits, rej, err := parseAll(t, []byte(goodProcess+"\n"+goodFile+"\n"))
	if err != nil || len(rej) != 0 || len(hits) != 2 {
		t.Fatalf("control: hits=%d rej=%+v err=%v", len(hits), rej, err)
	}
}

func TestParse_OversizedLineIsRejectedAndSkipped(t *testing.T) {
	long := `{"ClientId":"` + strings.Repeat("A", MaxLineLen) + `"}`
	data := []byte(long + "\n" + goodFile + "\n")
	hits, rej, err := parseAll(t, data)
	if err != nil {
		t.Fatalf("Parse aborted: %v", err)
	}
	if len(rej) != 1 || rej[0].Line != 1 || !errors.Is(rej[0].Err, ErrLineTooLong) {
		t.Fatalf("rejections = %+v, want line 1 ErrLineTooLong", rej)
	}
	if len(hits) != 1 || hits[0].Ref.Line != 2 {
		t.Fatalf("hits = %+v, want the good record on line 2", hits)
	}
	// The good record's offset must count the skipped bytes.
	if want := int64(len(long) + 1); hits[0].Ref.Offset != want {
		t.Errorf("offset = %d, want %d", hits[0].Ref.Offset, want)
	}
}

// A path is evidence. Names that hide their extension (U+202E), or hold a
// newline, are exactly what an attacker uses, so they must parse byte-exact:
// rejecting them would let a file name opt out of response. Display code
// escapes them instead.
func TestParse_KeepsHostilePathsExact(t *testing.T) {
	for _, tc := range []struct {
		name string
		json string // the path as JSON string content, with JSON escapes
		want string // the decoded path
	}{
		{"right-to-left override", `C:\\Users\\Public\\invoice\u202efdp.exe`, "C:\\Users\\Public\\invoice\u202efdp.exe"},
		{"newline", `/tmp/a\nb`, "/tmp/a\nb"},
		{"shell characters", `C:\\x\\a&b$c;d|e'f.exe`, `C:\x\a&b$c;d|e'f.exe`},
		{"leading dash", `-rf`, "-rf"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			line := strings.Replace(goodFile, `"/tmp/x"`, `"`+tc.json+`"`, 1)
			hits, rej, err := parseAll(t, []byte(line+"\n"))
			if err != nil || len(rej) != 0 || len(hits) != 1 {
				t.Fatalf("hits=%d rej=%+v err=%v", len(hits), rej, err)
			}
			if got := hits[0].Target.FilePath; got != tc.want {
				t.Errorf("FilePath = %q, want %q", got, tc.want)
			}
		})
	}
}

// A rejection's error must not carry the hostile bytes: callers log it, and
// 1000 kept rejections must not hold 1000 copies of a line of up to
// MaxLineLen bytes (256 KiB).
func TestParse_RejectionErrorsDoNotCopyInput(t *testing.T) {
	marker := "zzMARKERzz" + strings.Repeat("q", 1000)
	for name, line := range map[string]string{
		"target kind": strings.Replace(goodProcess, `"process"`, `"`+marker+`"`, 1),
		"start time":  strings.Replace(goodProcess, `2026-12-10T22:14:05Z`, marker, 1),
		"member name": strings.Replace(goodProcess, `"Pid":10`, `"Pid":10,"`+marker+`":1`, 1),
		"syntax":      `{"ClientId":"` + marker,
	} {
		t.Run(name, func(t *testing.T) {
			_, rej, err := parseAll(t, []byte(line+"\n"))
			if err != nil || len(rej) != 1 {
				t.Fatalf("rej=%+v err=%v", rej, err)
			}
			if msg := rej[0].Err.Error(); strings.Contains(msg, "zzMARKERzz") {
				t.Errorf("rejection error copies input: %.120s", msg)
			}
		})
	}
}

func TestParse_LineLengthBoundary(t *testing.T) {
	pad := func(n int) string { // goodFile padded with trailing spaces to n bytes
		return goodFile + strings.Repeat(" ", n-len(goodFile))
	}
	for _, tc := range []struct {
		name    string
		data    string
		wantHit bool
	}{
		{"at limit", pad(MaxLineLen) + "\n", true},
		{"at limit, no newline", pad(MaxLineLen), true},
		{"one over", pad(MaxLineLen+1) + "\n", false},
		{"one over, no newline", pad(MaxLineLen + 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits, rej, err := parseAll(t, []byte(tc.data))
			if err != nil {
				t.Fatal(err)
			}
			if got := len(hits) == 1; got != tc.wantHit {
				t.Fatalf("hits=%d rej=%+v", len(hits), rej)
			}
			if !tc.wantHit && (len(rej) != 1 || !errors.Is(rej[0].Err, ErrLineTooLong)) {
				t.Fatalf("rej=%+v, want one ErrLineTooLong", rej)
			}
		})
	}
}

func TestParse_CRLFKeepsCarriageReturnInRecord(t *testing.T) {
	hits, rej, err := parseAll(t, []byte(goodProcess+"\r\n"+goodFile+"\r\n"))
	if err != nil || len(rej) != 0 || len(hits) != 2 {
		t.Fatalf("hits=%d rej=%+v err=%v", len(hits), rej, err)
	}
	// The Ref covers the bytes as stored, so evidence.Read hashes match.
	if want := int64(len(goodProcess) + 1); hits[0].Ref.Length != want {
		t.Errorf("Length = %d, want %d (line plus CR)", hits[0].Ref.Length, want)
	}
	if want := int64(len(goodProcess) + 2); hits[1].Ref.Offset != want {
		t.Errorf("Offset = %d, want %d", hits[1].Ref.Offset, want)
	}
}

func TestParse_ReadErrorStopsWithError(t *testing.T) {
	boom := errors.New("disk gone")
	r := io.MultiReader(strings.NewReader(goodProcess+"\n"), iotest.ErrReader(boom))
	var hits int
	_, err := Parse(r, testInput, func(Hit) error { hits++; return nil })
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the read error", err)
	}
	if hits != 1 {
		t.Errorf("hits before the error = %d, want 1", hits)
	}
}

func TestParse_LastLineWithoutNewline(t *testing.T) {
	hits, rej, err := parseAll(t, []byte(goodProcess+"\n"+goodFile))
	if err != nil || len(rej) != 0 || len(hits) != 2 {
		t.Fatalf("hits=%d rej=%+v err=%v", len(hits), rej, err)
	}
}

func TestParse_TooManyRejectionsAborts(t *testing.T) {
	data := bytes.Repeat([]byte("x\n"), MaxRejections+1)
	_, rej, err := parseAll(t, data)
	if !errors.Is(err, ErrTooManyRejections) {
		t.Fatalf("err = %v, want ErrTooManyRejections", err)
	}
	if len(rej) != MaxRejections {
		t.Errorf("kept %d rejections, want the cap %d", len(rej), MaxRejections)
	}
}

func TestParse_CallbackErrorStopsParse(t *testing.T) {
	stop := errors.New("stop")
	calls := 0
	_, err := Parse(strings.NewReader(goodProcess+"\n"+goodFile+"\n"), testInput, func(Hit) error {
		calls++
		return stop
	})
	if !errors.Is(err, stop) || calls != 1 {
		t.Fatalf("err=%v calls=%d, want stop after 1 call", err, calls)
	}
}

// FuzzParse checks that no input makes Parse panic, and that every hit it
// accepts points at bytes that hash to its RecordSHA256.
func FuzzParse(f *testing.F) {
	seed, err := os.ReadFile("testdata/yarahits_v1.jsonl")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte(goodProcess + "\n" + goodFile))
	f.Add([]byte("\n\n{}\n[]\n\xff\n"))
	f.Add([]byte(strings.Repeat("{", 100)))
	f.Add([]byte(offlineFile + "\n" + EndRow))
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzParse(t, data, "")
		fuzzParse(t, data, offlineKey)
	})
}

// fuzzParse checks one parse path: an empty hostKey is the server path.
func fuzzParse(t *testing.T, data []byte, hostKey string) {
	t.Helper()
	var hits []Hit
	collect := func(h Hit) error {
		hits = append(hits, h)
		return nil
	}
	var (
		rej []Rejection
		err error
	)
	if hostKey == "" {
		rej, err = Parse(bytes.NewReader(data), testInput, collect)
	} else {
		rej, err = ParseCollection(bytes.NewReader(data), testInput, hostKey, collect)
	}
	if err != nil && !errors.Is(err, ErrTooManyRejections) {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rej) > MaxRejections {
		t.Fatalf("%d rejections, above the cap", len(rej))
	}
	for _, h := range hits {
		// An offline hit never carries a client ID; a server hit always does.
		offline := hostKey != ""
		if offline != (h.ClientID == "") || (offline && h.HostKey != hostKey) {
			t.Fatalf("hit host = %q %q on path %q", h.ClientID, h.HostKey, hostKey)
		}
		r := h.Ref
		if r.Offset < 0 || r.Length <= 0 || r.Offset+r.Length > int64(len(data)) {
			t.Fatalf("ref out of range: %+v (input %d bytes)", r, len(data))
		}
		if hexSum(data[r.Offset:r.Offset+r.Length]) != r.RecordSHA256 {
			t.Fatalf("ref hash does not match its bytes: %+v", r)
		}
	}
}

// longPathFile is a valid file row whose FilePath holds n copies of a 3-byte
// character written as a JSON escape, then extra ASCII bytes. The row is
// valid in every other column. It is a file row because a process row has no
// path column.
func longPathFile(n, extra int) (line string, path string) {
	path = strings.Repeat("中", n) + strings.Repeat("a", extra)
	esc := strings.Repeat("\\u4e2d", n) + strings.Repeat("a", extra)
	return strings.Replace(goodFile, `"/tmp/x"`, `"`+esc+`"`, 1), path
}

// A Windows long path holds up to 32767 UTF-16 units, which is 98301 UTF-8
// bytes at most. The row must import, and its line, with JSON escapes, is about 196 KB.
func TestParse_LongWindowsPathAccepted(t *testing.T) {
	line, path := longPathFile(32767, 0)
	if len(path) != MaxPathLen {
		t.Fatalf("test path is %d bytes, want MaxPathLen %d", len(path), MaxPathLen)
	}
	// 6 bytes of escape for each 3-byte character: the line must be above
	// 128 KiB and within MaxLineLen, so a lower MaxLineLen fails this test.
	if len(line) <= 128<<10 || len(line) > MaxLineLen {
		t.Fatalf("test line is %d bytes, want above 128 KiB and at most MaxLineLen", len(line))
	}
	hits, rej, err := parseAll(t, []byte(line+"\n"))
	if err != nil || len(rej) != 0 || len(hits) != 1 {
		t.Fatalf("hits=%d rej=%+v err=%v", len(hits), rej, err)
	}
	if hits[0].Target.FilePath != path {
		t.Errorf("FilePath differs from the input path (len %d)", len(hits[0].Target.FilePath))
	}
}

func TestParse_PathOneAboveLimitRejected(t *testing.T) {
	line, _ := longPathFile(32767, 1)
	// A good line first, so the offset of the bad line is not the zero value.
	hits, rej, err := parseAll(t, []byte(goodFile+"\n"+line+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || len(rej) != 1 {
		t.Fatalf("hits=%d rej=%+v, want one hit and one rejection", len(hits), rej)
	}
	wantOffset := int64(len(goodFile) + 1)
	if !errors.Is(rej[0].Err, ErrInvalidRow) || rej[0].Line != 2 || rej[0].Offset != wantOffset {
		t.Errorf("rejection = %+v, want line 2 offset %d ErrInvalidRow", rej[0], wantOffset)
	}
}

func TestParse_LineOneAboveLimitRejected(t *testing.T) {
	long := `{"ClientId":"` + strings.Repeat("A", MaxLineLen+1-len(`{"ClientId":""}`)) + `"}`
	if len(long) != MaxLineLen+1 {
		t.Fatalf("test line is %d bytes, want %d", len(long), MaxLineLen+1)
	}
	// A good line first, so the offset of the long line is not the zero value.
	hits, rej, err := parseAll(t, []byte(goodFile+"\n"+long+"\n"+goodFile+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	wantOffset := int64(len(goodFile) + 1)
	if len(rej) != 1 || rej[0].Line != 2 || rej[0].Offset != wantOffset || !errors.Is(rej[0].Err, ErrLineTooLong) {
		t.Fatalf("rejections = %+v, want line 2 offset %d ErrLineTooLong", rej, wantOffset)
	}
	if len(hits) != 2 || hits[0].Ref.Line != 1 || hits[1].Ref.Line != 3 {
		t.Fatalf("hits = %+v, want lines 1 and 3 parsed", hits)
	}
}
