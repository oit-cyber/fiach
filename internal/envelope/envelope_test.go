package envelope

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json/v2"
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

func sealApproval(t *testing.T, priv ed25519.PrivateKey) []byte {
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
		{"other domain", sealApproval(t, priv), 1 << 16, ErrBadSignature},
		{"short sig", []byte(`{"body":{"name":"a","n":1},"key_id":"` + id + `","sig":"` + base64.StdEncoding.EncodeToString([]byte("short")) + `"}` + "\n"), 1 << 16, ErrMalformed},
		{"key id not hex", []byte(`{"body":{"name":"a","n":1},"key_id":"` + strings.Repeat("g", 64) + `","sig":"` + sig + `"}` + "\n"), 1 << 16, ErrMalformed},
		{"key id uppercase", []byte(`{"body":{"name":"a","n":1},"key_id":"` + strings.ToUpper(id) + `","sig":"` + sig + `"}` + "\n"), 1 << 16, ErrMalformed},
		{"key id short", []byte(`{"body":{"name":"a","n":1},"key_id":"ab","sig":"` + sig + `"}` + "\n"), 1 << 16, ErrMalformed},
		{"empty", nil, 1 << 16, ErrMalformed},
		{"CRLF line end", append(bytes.Clone(bytes.TrimSuffix(good, []byte("\n"))), "\r\n"...), 1 << 16, ErrMalformed},
		// The signature covers the real body, so the null body fails the
		// signature check. The null body itself is not the reason.
		{"body null, signature of other body", []byte(`{"body":null,"key_id":"` + id + `","sig":"` + sig + `"}` + "\n"), 1 << 16, ErrBadSignature},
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

func TestOpen_KeyBinding(t *testing.T) {
	pub, priv := newKey(t)
	other, _ := newKey(t)
	good := seal(t, priv, testBody{Name: "a", N: 1})
	cases := map[string]func(string) (ed25519.PublicKey, bool){
		"wrong length": func(string) (ed25519.PublicKey, bool) { return pub[:31], true },
		"other key":    func(string) (ed25519.PublicKey, bool) { return other, true },
		"nil keyOf":    nil,
	}
	if _, _, err := Open(testDomain, good, 1<<16, keyring(pub)); err != nil {
		t.Fatalf("control did not open: %v", err)
	}
	for name, keys := range cases {
		t.Run(name, func(t *testing.T) {
			_, _, err := Open(testDomain, good, 1<<16, keys)
			if !errors.Is(err, ErrUnknownKey) {
				t.Fatalf("err = %v, want ErrUnknownKey", err)
			}
		})
	}
}

func TestSeal_BadKeyLengthIsAnError(t *testing.T) {
	if _, err := Seal(testDomain, ed25519.PrivateKey("short"), testBody{}); err == nil {
		t.Fatal("want an error for a short private key")
	}
}

// Open checks the frame only. A body with other spacing that the key holder
// signed comes back as signed; the caller checks the body form.
func TestOpen_ReturnsSignedBodyBytes(t *testing.T) {
	pub, priv := newKey(t)
	raw := signRaw(priv, []byte(`{"name": "a",  "n":1}`))
	body, _, err := Open(testDomain, raw, 1<<16, keyring(pub))
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"name": "a",  "n":1}`; string(body) != want {
		t.Fatalf("body = %q, want %q", body, want)
	}
}

// signRaw frames body bytes as they are, without the deterministic encoder.
func signRaw(priv ed25519.PrivateKey, body []byte) []byte {
	pub := ed25519.PublicKey(priv[ed25519.SeedSize:])
	sig := ed25519.Sign(priv, append([]byte(testDomain), body...))
	return encode(body, KeyID(pub), sig)
}

func FuzzOpen(f *testing.F) {
	pub, priv := newKey(f)
	f.Add(seal(f, priv, testBody{Name: "a", N: 1}))
	f.Add(signRaw(priv, []byte(`{"name": "a",  "n":1}`)))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, raw []byte) {
		body, id, err := Open(testDomain, raw, 1<<16, keyring(pub))
		if err != nil {
			return
		}
		if id != KeyID(pub) {
			t.Fatal("accepted key ID is not the test key")
		}
		// Decode the sig from the input without Open or encode.
		var w struct {
			Sig string `json:"sig"`
		}
		if err := json.Unmarshal(raw, &w); err != nil {
			t.Fatalf("accepted input does not parse: %v", err)
		}
		sig, err := base64.StdEncoding.DecodeString(w.Sig)
		if err != nil {
			t.Fatalf("accepted input has bad sig: %v", err)
		}
		if !ed25519.Verify(pub, append([]byte(testDomain), body...), sig) {
			t.Fatal("accepted input does not verify")
		}
	})
}

// A signed `null` body is a valid envelope. Open checks the frame and the
// signature only, so each caller must refuse the body form itself.
func TestOpen_ValidlySignedNullBody(t *testing.T) {
	pub, priv := newKey(t)
	body, keyID, err := Open(testDomain, signRaw(priv, []byte("null")), 1<<16, keyring(pub))
	if err != nil {
		t.Fatalf("Open refused a signed null body: %v", err)
	}
	if string(body) != "null" || keyID != KeyID(pub) {
		t.Fatalf("body = %q, key = %q", body, keyID)
	}
	// Positive control: the same frame with another key is refused.
	other, _ := newKey(t)
	if _, _, err := Open(testDomain, signRaw(priv, []byte("null")), 1<<16, keyring(other)); err == nil {
		t.Fatal("control: Open accepted a key that did not sign")
	}
}
