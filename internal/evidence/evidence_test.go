package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"os"
	"path/filepath"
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

func TestPut_DifferentCollectorForSameInputIsRefused(t *testing.T) {
	s := newStore(t, 1<<20)
	data := []byte("x\n")
	if _, err := s.Put(bytes.NewReader(data), collector); err != nil {
		t.Fatal(err)
	}
	other := strings.Repeat("ab", 32)
	if _, err := s.Put(bytes.NewReader(data), other); !errors.Is(err, ErrCollectorMismatch) {
		t.Errorf("err = %v, want ErrCollectorMismatch", err)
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
