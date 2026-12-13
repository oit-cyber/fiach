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
