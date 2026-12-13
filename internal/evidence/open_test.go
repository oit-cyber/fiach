package evidence

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

func TestOpenInput_ReturnsTheStoredBytes(t *testing.T) {
	s := newStore(t, 1<<20)
	data := []byte("zip bytes")
	in, err := s.Put(bytes.NewReader(data), collector)
	if err != nil {
		t.Fatal(err)
	}
	f, err := s.OpenInput(in.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	})
	got, err := io.ReadAll(f)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("read %q, %v", got, err)
	}
}

// A stored input that no longer matches its hash is never handed out: the
// caller would analyse bytes that the report's hash does not describe.
func TestOpenInput_RefusesChangedInput(t *testing.T) {
	s := newStore(t, 1<<20)
	in, err := s.Put(strings.NewReader("original"), collector)
	if err != nil {
		t.Fatal(err)
	}
	p := s.inputPath(in.SHA256)
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := s.OpenInput(in.SHA256)
	if !errors.Is(err, ErrStoreCorrupt) || f != nil {
		t.Fatalf("f=%v err=%v, want nil and ErrStoreCorrupt", f, err)
	}
}

func TestOpenInput_RefusesBadOrUnknownHash(t *testing.T) {
	s := newStore(t, 1<<20)
	if _, err := s.OpenInput("../../etc/passwd"); !errors.Is(err, ErrInvalidHash) {
		t.Fatalf("bad hash: err = %v", err)
	}
	if _, err := s.OpenInput(strings.Repeat("a", 64)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown hash: err = %v", err)
	}
}

func TestStore_Collector(t *testing.T) {
	s := newStore(t, 1<<20)
	in, err := s.Put(strings.NewReader("zip bytes"), collector)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Collector(in.SHA256)
	if err != nil || got != collector {
		t.Fatalf("Collector = %q, %v; want %q", got, err, collector)
	}
	if _, err := s.Collector(strings.Repeat("a", 64)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown input: err = %v, want ErrNotFound", err)
	}
}

// Collector is public, so it must refuse a value that is not a hash before
// it builds a path. The error must not carry the input bytes.
func TestStore_Collector_RefusesBadHash(t *testing.T) {
	s := newStore(t, 1<<20)
	for _, in := range []string{"../../etc/passwd", "a", ""} {
		_, err := s.Collector(in)
		if !errors.Is(err, ErrInvalidHash) {
			t.Errorf("Collector(%q): err = %v, want ErrInvalidHash", in, err)
			continue
		}
		if want := ErrInvalidHash.Error() + ": input hash"; err.Error() != want {
			t.Errorf("Collector(%q): error text = %q, want %q", in, err.Error(), want)
		}
	}
}

// hostileMarker stands in for bytes an attacker picks. It is 63 characters,
// so it is not a hash and every hash check refuses it. hostileHex is the
// same marker padded to 64 hex characters: a valid hash that is not recorded.
const (
	hostileMarker = "deadbeef" + "0000000000000000000000000000000000000000000000000000000"
	hostileHex    = "deadbeef" + "00000000000000000000000000000000000000000000000000000000"
)

// Each hash error names the rule and the field. It never echoes the value.
func TestHashErrors_OmitInputBytes(t *testing.T) {
	s := newStore(t, 1<<20)
	cases := []struct {
		name string
		call func(v string) error
		want string
	}{
		{"OpenInput", func(v string) error { _, err := s.OpenInput(v); return err }, ErrInvalidHash.Error() + ": input hash"},
		{"Collector", func(v string) error { _, err := s.Collector(v); return err }, ErrInvalidHash.Error() + ": input hash"},
		{"Put", func(v string) error { _, err := s.Put(strings.NewReader("x"), v); return err }, ErrInvalidHash.Error() + ": collector hash"},
	}
	for _, tc := range cases {
		for _, v := range []string{"a", "", hostileMarker} {
			err := tc.call(v)
			if !errors.Is(err, ErrInvalidHash) {
				t.Errorf("%s(%q): err = %v, want ErrInvalidHash", tc.name, v, err)
				continue
			}
			if err.Error() != tc.want {
				t.Errorf("%s(%q): error text = %q, want %q", tc.name, v, err.Error(), tc.want)
			}
			if strings.Contains(err.Error(), "deadbeef") {
				t.Errorf("%s(%q): error text holds the marker: %v", tc.name, v, err)
			}
		}
	}
}

// Read checks the reference before it reads any bytes. Its errors must not
// echo the hash fields of the reference.
func TestRead_ErrorsOmitReferenceBytes(t *testing.T) {
	s := newStore(t, 1<<20)
	in, err := s.Put(strings.NewReader("zip bytes"), collector)
	if err != nil {
		t.Fatal(err)
	}
	valid := strings.Repeat("ab", 32)

	badHash := Ref{InputSHA256: hostileMarker, CollectorSHA256: collector, RecordSHA256: valid, Length: 1}
	_, err = s.Read(badHash)
	if want := ErrInvalidRef.Error() + ": " + ErrInvalidHash.Error() + ": hash"; err == nil || err.Error() != want {
		t.Errorf("bad hash: error text = %v, want %q", err, want)
	}

	// Positive control: the same reference with a valid hash fails on the
	// collector check, so the check below sees a real collector error.
	wrongCollector := Ref{InputSHA256: in.SHA256, CollectorSHA256: hostileHex, RecordSHA256: valid, Length: 1}
	_, err = s.Read(wrongCollector)
	if !errors.Is(err, ErrCollectorMismatch) {
		t.Fatalf("wrong collector: err = %v, want ErrCollectorMismatch", err)
	}
	if want := ErrCollectorMismatch.Error() + ": the stored collector record does not match"; err.Error() != want {
		t.Errorf("wrong collector: error text = %q, want %q", err.Error(), want)
	}
	if strings.Contains(err.Error(), "deadbeef") {
		t.Errorf("wrong collector: error text holds the marker: %v", err)
	}
}

// A missing collector record is a missing input, not a corrupt one. The
// control shows the same call succeeds while the record exists.
func TestStore_Collector_NoRecord(t *testing.T) {
	s := newStore(t, 1<<20)
	in, err := s.Put(strings.NewReader("zip bytes"), collector)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.Collector(in.SHA256); err != nil || got != collector {
		t.Fatalf("control: Collector = %q, %v; want %q", got, err, collector)
	}
	if err := os.Remove(s.inputPath(in.SHA256) + ".collector"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Collector(in.SHA256); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: err = %v, want ErrNotFound", err)
	}
}
