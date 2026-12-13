package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

const collector = "c0ffee0000000000000000000000000000000000000000000000000000000000"

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func newStore(t *testing.T, maxSize int64) *Store {
	t.Helper()
	s, err := Open(t.TempDir(), maxSize)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return s
}

func TestPut_StoresReadOnlyUnderContentAddress(t *testing.T) {
	s := newStore(t, 1<<20)
	data := []byte("line one\nline two\n")

	in, err := s.Put(bytes.NewReader(data), collector)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if in.SHA256 != sum(data) {
		t.Errorf("SHA256 = %s, want %s", in.SHA256, sum(data))
	}
	if in.Size != int64(len(data)) || in.CollectorSHA256 != collector {
		t.Errorf("Input = %+v", in)
	}

	fi, err := os.Stat(s.inputPath(in.SHA256))
	if err != nil {
		t.Fatalf("stored file: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o400 {
		t.Errorf("stored file mode = %o, want 400", perm)
	}
}

func TestPut_SameInputAgainReturnsSameInput(t *testing.T) {
	s := newStore(t, 1<<20)
	data := []byte("same bytes\n")
	first, err := s.Put(bytes.NewReader(data), collector)
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.Put(bytes.NewReader(data), collector)
	if err != nil {
		t.Fatalf("second Put: %v", err)
	}
	if first != second {
		t.Errorf("second Put = %+v, want %+v", second, first)
	}
}

// A stored input whose bytes no longer match its name must not be accepted
// as the copy of a new, identical input: that would hide the damage.
func TestPut_SameInputOverCorruptStoredCopyIsRefused(t *testing.T) {
	s := newStore(t, 1<<20)
	data := []byte("original\n")
	in, err := s.Put(bytes.NewReader(data), collector)
	if err != nil {
		t.Fatal(err)
	}
	p := s.inputPath(in.SHA256)
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("damaged\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Put(bytes.NewReader(data), collector); !errors.Is(err, ErrStoreCorrupt) {
		t.Errorf("err = %v, want ErrStoreCorrupt", err)
	}
}

// Concurrent Puts of one input race to write its collector record. None may
// see a half-written record and report a false mismatch.
func TestPut_ConcurrentSameInputAllSucceed(t *testing.T) {
	s := newStore(t, 1<<20)
	data := []byte("raced\n")
	const n = 32
	errs := make(chan error, n)
	var start sync.WaitGroup
	start.Add(1)
	for range n {
		go func() {
			start.Wait()
			_, err := s.Put(bytes.NewReader(data), collector)
			errs <- err
		}()
	}
	start.Done()
	for range n {
		if err := <-errs; err != nil {
			t.Errorf("Put: %v", err)
		}
	}
}

func TestOpen_RefusesSizeLimitThatOverflows(t *testing.T) {
	if _, err := Open(t.TempDir(), math.MaxInt64); err == nil {
		t.Fatal("Open accepted math.MaxInt64, where maxSize+1 overflows")
	}
}

// The same bytes can come from two collector binaries: an empty artifact is
// the same few bytes in every zip. The record keeps both, and a reference
// with either collector reads back. A collector that never stored the input
// is still refused.
func TestPut_SecondCollectorJoinsTheSet(t *testing.T) {
	s := newStore(t, 1<<20)
	data := []byte("x\n")
	other := strings.Repeat("ab", 32)
	if _, err := s.Put(bytes.NewReader(data), other); err != nil {
		t.Fatal(err)
	}
	in, err := s.Put(bytes.NewReader(data), collector)
	if err != nil {
		t.Fatalf("Put with a second collector: %v", err)
	}
	if in.CollectorSHA256 != collector {
		t.Errorf("Input.CollectorSHA256 = %s, want the collector of this Put", in.CollectorSHA256)
	}
	// A repeat adds nothing.
	if _, err := s.Put(bytes.NewReader(data), collector); err != nil {
		t.Fatal(err)
	}
	got, err := s.Collectors(in.SHA256)
	want := []string{other, collector}
	slices.Sort(want)
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("Collectors = %v, %v; want %v", got, err, want)
	}
	for _, c := range want {
		ref := Ref{InputSHA256: in.SHA256, CollectorSHA256: c, Offset: 0, Length: 1, RecordSHA256: sum([]byte("x"))}
		if _, err := s.Read(ref); err != nil {
			t.Errorf("Read with collector %s: %v", c, err)
		}
	}
	// Positive control: a third collector is refused.
	ref := Ref{InputSHA256: in.SHA256, CollectorSHA256: strings.Repeat("cd", 32), Offset: 0, Length: 1, RecordSHA256: sum([]byte("x"))}
	if _, err := s.Read(ref); !errors.Is(err, ErrCollectorMismatch) {
		t.Errorf("Read with a collector not in the set: err = %v, want ErrCollectorMismatch", err)
	}
}

// writeRecord replaces the collector record of an input with body.
func writeRecord(t *testing.T, s *Store, inputSHA, body string) {
	t.Helper()
	path := s.inputPath(inputSHA) + ".collector"
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCollectors_RefusesATamperedRecord(t *testing.T) {
	a, b := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	for name, body := range map[string]string{
		"not hex":       a + "\n" + strings.Repeat("zz", 32),
		"upper case":    strings.ToUpper(a),
		"unsorted":      b + "\n" + a,
		"duplicate":     a + "\n" + a,
		"empty line":    a + "\n\n" + b,
		"trailing line": a + "\n",
		"empty":         "",
	} {
		t.Run(name, func(t *testing.T) {
			s := newStore(t, 1<<20)
			in, err := s.Put(strings.NewReader("data"), collector)
			if err != nil {
				t.Fatal(err)
			}
			writeRecord(t, s, in.SHA256, body)
			if _, err := s.Collectors(in.SHA256); !errors.Is(err, ErrBadCollectorRecord) {
				t.Errorf("Collectors: err = %v, want ErrBadCollectorRecord", err)
			}
			if _, err := s.Put(strings.NewReader("data"), collector); !errors.Is(err, ErrBadCollectorRecord) {
				t.Errorf("Put: err = %v, want ErrBadCollectorRecord", err)
			}
		})
	}
	// Positive control: a record of an earlier build (one hash, no newline)
	// and a sorted set of two both read.
	s := newStore(t, 1<<20)
	in, err := s.Put(strings.NewReader("data"), collector)
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{a, a + "\n" + b} {
		writeRecord(t, s, in.SHA256, body)
		if got, err := s.Collectors(in.SHA256); err != nil || len(got) != strings.Count(body, "\n")+1 {
			t.Errorf("control: Collectors(%q) = %v, %v", body, got, err)
		}
	}
}

func TestPut_RefusesInputAboveLimitAndLeavesNothing(t *testing.T) {
	s := newStore(t, 8)
	if _, err := s.Put(bytes.NewReader([]byte("123456789")), collector); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	// Exactly at the limit is accepted: the limit is inclusive.
	if _, err := s.Put(bytes.NewReader([]byte("12345678")), collector); err != nil {
		t.Fatalf("at limit: %v", err)
	}
	entries, err := os.ReadDir(filepath.Join(s.root, "tmp"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("tmp holds %d leftover files after a refused Put", len(entries))
	}
}

func TestPut_RefusesMalformedCollectorHash(t *testing.T) {
	s := newStore(t, 1<<20)
	for _, bad := range []string{"", "xyz", strings.Repeat("A", 64), "../" + strings.Repeat("a", 61)} {
		if _, err := s.Put(bytes.NewReader([]byte("x")), bad); !errors.Is(err, ErrInvalidHash) {
			t.Errorf("collector %q: err = %v, want ErrInvalidHash", bad, err)
		}
	}
}

func refFor(t *testing.T, s *Store, data []byte, off, n int64) Ref {
	t.Helper()
	in, err := s.Put(bytes.NewReader(data), collector)
	if err != nil {
		t.Fatal(err)
	}
	return Ref{
		InputSHA256:     in.SHA256,
		CollectorSHA256: collector,
		Offset:          off,
		Length:          n,
		RecordSHA256:    sum(data[off : off+n]),
	}
}

func TestRead_ReturnsExactRecordBytes(t *testing.T) {
	s := newStore(t, 1<<20)
	data := []byte("{\"a\":1}\n{\"b\":2}\n")
	ref := refFor(t, s, data, 8, 7)

	got, err := s.Read(ref)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if string(got) != `{"b":2}` {
		t.Errorf("Read = %q, want %q", got, `{"b":2}`)
	}
}

func TestRead_ChangedStoredFileGivesRecordMismatch(t *testing.T) {
	s := newStore(t, 1<<20)
	data := []byte("{\"a\":1}\n{\"b\":2}\n")
	ref := refFor(t, s, data, 8, 7)

	// Simulate tampering by someone with more rights than the store.
	p := s.inputPath(ref.InputSHA256)
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(data, []byte(`"b":2`), []byte(`"b":3`), 1)
	if err := os.WriteFile(p, tampered, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := s.Read(ref); !errors.Is(err, ErrRecordMismatch) {
		t.Errorf("err = %v, want ErrRecordMismatch", err)
	}
}

func TestRead_RefusesInvalidRefs(t *testing.T) {
	s := newStore(t, 4<<20)
	// Larger than MaxRecordLen, so "over record maximum" would read
	// successfully (and fail only on the hash) if the length check went away.
	data := bytes.Repeat([]byte("0123456789"), MaxRecordLen/10+10)
	good := refFor(t, s, data, 2, 3)

	cases := []struct {
		name   string
		mutate func(r *Ref)
		want   error
	}{
		{"negative offset", func(r *Ref) { r.Offset = -1 }, ErrInvalidRef},
		{"zero length", func(r *Ref) { r.Length = 0 }, ErrInvalidRef},
		{"past end of input", func(r *Ref) { r.Offset, r.Length = int64(len(data))-2, 5 }, ErrInvalidRef},
		{"offset overflow", func(r *Ref) { r.Offset, r.Length = math.MaxInt64, 1 }, ErrInvalidRef},
		{"over record maximum", func(r *Ref) { r.Offset, r.Length = 0, MaxRecordLen+1 }, ErrInvalidRef},
		{"path in input hash", func(r *Ref) { r.InputSHA256 = "../../" + r.InputSHA256[6:] }, ErrInvalidRef},
		{"bad record hash", func(r *Ref) { r.RecordSHA256 = "nothex" }, ErrInvalidRef},
		{"unknown input", func(r *Ref) { r.InputSHA256 = strings.Repeat("0", 64) }, ErrNotFound},
		{"other collector", func(r *Ref) { r.CollectorSHA256 = strings.Repeat("ab", 32) }, ErrCollectorMismatch},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := good
			c.mutate(&r)
			if _, err := s.Read(r); !errors.Is(err, c.want) {
				t.Errorf("err = %v, want %v", err, c.want)
			}
		})
	}
	// Positive control: the unmodified ref reads, so each refusal above is
	// caused by its mutation, not by a broken fixture.
	if _, err := s.Read(good); err != nil {
		t.Fatalf("control ref: %v", err)
	}
}
