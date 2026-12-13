package graph

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"testing"
)

// secret is one thing that must stay encrypted, with the byte strings that
// stand for it on disk.
type secret struct {
	name    string
	needles []string
}

type form struct {
	desc string
	b    []byte
}

// needleForms returns the needle as raw bytes and, for each of the three
// alignments in a base64 stream, the base64 characters that depend only on the
// needle's bytes. A character that mixes in a neighbour byte is dropped. A
// base64 form is kept only when it has at least 4 characters. graphdb's JSON
// snapshot stores a string value as base64, so a raw search alone would pass
// on an unencrypted store.
func needleForms(needle string) []form {
	forms := []form{{"raw", []byte(needle)}}
	n := len(needle)
	for pad := range 3 {
		enc := base64.RawStdEncoding.EncodeToString(append(make([]byte, pad), needle...))
		var kept []byte
		for c := range len(enc) {
			first, last := 6*c/8, (6*c+5)/8
			if first >= pad && last <= pad+n-1 {
				kept = append(kept, enc[c])
			}
		}
		if len(kept) >= 4 {
			forms = append(forms, form{fmt.Sprintf("base64 alignment %d", pad), kept})
		}
	}
	return forms
}

// filesContaining returns the files under root that hold any form of any
// needle of the secret, every file under root, and the description of the
// first form found.
func filesContaining(t *testing.T, root string, sec secret) (hits, all []string, found string) {
	t.Helper()
	all = filesUnder(t, root)
	for _, f := range all {
		b, err := os.ReadFile(f) //nolint:gosec // G304: the path comes from walking a test folder.
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		if d := firstForm(b, sec); d != "" {
			hits = append(hits, f)
			if found == "" {
				found = d
			}
		}
	}
	return hits, all, found
}

func firstForm(data []byte, sec secret) string {
	for _, needle := range sec.needles {
		for _, v := range needleForms(needle) {
			if bytes.Contains(data, v.b) {
				return fmt.Sprintf("%s of %q", v.desc, needle)
			}
		}
	}
	return ""
}

// Positive control for the window code: a buffer that holds the needle at
// each of the three offsets must be found by a kept base64 form.
func TestNeedleForms_FindBase64AtEveryOffset(t *testing.T) {
	for _, needle := range []string{`"key"`, `"Host"`, `"name"`, "cust-a", marker} {
		for pad := range 3 {
			raw := append(append(bytes.Repeat([]byte{0xA5}, pad), needle...), 0x5A, 0xC3)
			buf := []byte(`{"v":"` + base64.StdEncoding.EncodeToString(raw) + `"}`)
			var found bool
			for _, f := range needleForms(needle) {
				if f.desc != "raw" && bytes.Contains(buf, f.b) {
					found = true
				}
			}
			if !found {
				t.Errorf("needle %q at offset %d: no base64 form found it", needle, pad)
			}
		}
	}
}

func TestNeedleForms_NoShortOrEmptyForm(t *testing.T) {
	for _, needle := range []string{"a", "ab", `"k"`, `"key"`} {
		for _, f := range needleForms(needle) {
			if f.desc != "raw" && len(f.b) < 4 {
				t.Errorf("needle %q: form %s has %d characters", needle, f.desc, len(f.b))
			}
		}
	}
}
