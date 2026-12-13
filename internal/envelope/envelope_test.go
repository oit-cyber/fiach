package envelope

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

const testDomain = "fiach/plan/v1/"

type testBody struct {
	Name string `json:"name"`
	N    int    `json:"n"`
}

func newKey(t testing.TB) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func keyring(pub ed25519.PublicKey) func(string) (ed25519.PublicKey, bool) {
	return func(id string) (ed25519.PublicKey, bool) {
		if id == KeyID(pub) {
			return pub, true
		}
		return nil, false
	}
}

func seal(t testing.TB, priv ed25519.PrivateKey, body any) []byte {
	t.Helper()
	raw, err := Seal(testDomain, priv, body)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestSealOpen_RoundTrip(t *testing.T) {
	pub, priv := newKey(t)
	raw := seal(t, priv, testBody{Name: "a", N: 1})
	body, id, err := Open(testDomain, raw, 1<<16, keyring(pub))
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"name":"a","n":1}`; string(body) != want {
		t.Fatalf("body = %q, want %q", body, want)
	}
	if id != KeyID(pub) {
		t.Fatalf("key id = %q, want %q", id, KeyID(pub))
	}
	if len(id) != 64 {
		t.Fatalf("key id length = %d", len(id))
	}
}

func TestHash_UsesDomain(t *testing.T) {
	a := Hash("fiach/plan/v1/", []byte("x"))
	b := Hash("fiach/approval/v1/", []byte("x"))
	if a == b || len(a) != 64 {
		t.Fatalf("hash does not separate domains: %q %q", a, b)
	}
}

func seal2(t *testing.T, priv ed25519.PrivateKey) []byte {
	t.Helper()
	raw, err := Seal("fiach/approval/v1/", priv, testBody{Name: "a", N: 1})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestOpen_Rejects(t *testing.T) {
	pub, priv := newKey(t)
	good := seal(t, priv, testBody{Name: "a", N: 1})
	id := KeyID(pub)
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(testDomain+`{"name":"a","n":1}`)))

	tests := []struct {
		name string
		raw  []byte
		max  int
		want error
	}{
		{"over max", good, len(good) - 1, ErrMalformed},
		{"no trailing newline", bytes.TrimSuffix(good, []byte("\n")), 1 << 16, ErrMalformed},
		{"two newlines", append(bytes.Clone(good), '\n'), 1 << 16, ErrMalformed},
		{"extra member", []byte(`{"body":{"name":"a","n":1},"key_id":"` + id + `","sig":"` + sig + `","x":1}` + "\n"), 1 << 16, ErrMalformed},
		{"reordered", []byte(`{"key_id":"` + id + `","body":{"name":"a","n":1},"sig":"` + sig + `"}` + "\n"), 1 << 16, ErrMalformed},
		{"spaces", []byte(`{"body": {"name":"a","n":1},"key_id":"` + id + `","sig":"` + sig + `"}` + "\n"), 1 << 16, ErrMalformed},
		{"unknown key", []byte(`{"body":{"name":"a","n":1},"key_id":"` + strings.Repeat("0", 64) + `","sig":"` + sig + `"}` + "\n"), 1 << 16, ErrUnknownKey},
		{"body byte changed", []byte(strings.Replace(string(good), `"n":1`, `"n":2`, 1)), 1 << 16, ErrBadSignature},
		{"other domain", seal2(t, priv), 1 << 16, ErrBadSignature},
		{"short sig", []byte(`{"body":{"name":"a","n":1},"key_id":"` + id + `","sig":"` + base64.StdEncoding.EncodeToString([]byte("short")) + `"}` + "\n"), 1 << 16, ErrMalformed},
		{"key id not hex", []byte(`{"body":{"name":"a","n":1},"key_id":"` + strings.Repeat("g", 64) + `","sig":"` + sig + `"}` + "\n"), 1 << 16, ErrMalformed},
		{"key id uppercase", []byte(`{"body":{"name":"a","n":1},"key_id":"` + strings.ToUpper(id) + `","sig":"` + sig + `"}` + "\n"), 1 << 16, ErrMalformed},
		{"key id short", []byte(`{"body":{"name":"a","n":1},"key_id":"ab","sig":"` + sig + `"}` + "\n"), 1 << 16, ErrMalformed},
		{"empty", nil, 1 << 16, ErrMalformed},
	}
	// Positive control: the unmodified value must open under the same setup.
	if _, _, err := Open(testDomain, good, 1<<16, keyring(pub)); err != nil {
		t.Fatalf("control did not open: %v", err)
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := Open(testDomain, tc.raw, tc.max, keyring(pub))
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestOpen_ErrorsDoNotCopyInput(t *testing.T) {
	pub, priv := newKey(t)
	good := seal(t, priv, testBody{Name: "\u202eSECRET", N: 1})
	if _, _, err := Open(testDomain, good, 1<<16, keyring(pub)); err != nil {
		t.Fatalf("control did not open: %v", err)
	}
	cases := map[string][]byte{
		"changed":  []byte(strings.Replace(string(good), `"n":1`, `"n":2`, 1)),
		"spaces":   []byte(strings.Replace(string(good), `"body":`, `"body": `, 1)),
		"extra":    []byte(strings.Replace(string(good), `,"sig"`, `,"x":"SECRET","sig"`, 1)),
		"no key":   good,
		"truncate": good[:len(good)-5],
	}
	for name, raw := range cases {
		keys := keyring(pub)
		if name == "no key" {
			keys = func(string) (ed25519.PublicKey, bool) { return nil, false }
		}
		_, _, err := Open(testDomain, raw, 1<<16, keys)
		if err == nil {
			t.Fatalf("%s: want an error", name)
		}
		if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "202e") {
			t.Fatalf("%s: error copies input: %v", name, err)
		}
	}
}

func FuzzOpen(f *testing.F) {
	pub, priv := newKey(f)
	f.Add(seal(f, priv, testBody{Name: "a", N: 1}))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, raw []byte) {
		body, id, err := Open(testDomain, raw, 1<<16, keyring(pub))
		if err != nil {
			return
		}
		// An accepted input is the one canonical encoding of its parts.
		sig := raw[bytes.LastIndex(raw, []byte(`"sig":"`))+len(`"sig":"`):]
		sig = sig[:bytes.IndexByte(sig, '"')]
		s, err := base64.StdEncoding.DecodeString(string(sig))
		if err != nil {
			t.Fatalf("accepted input has bad sig: %v", err)
		}
		if !bytes.Equal(encode(body, id, s), raw) {
			t.Fatal("accepted input does not re-encode to the same bytes")
		}
	})
}
