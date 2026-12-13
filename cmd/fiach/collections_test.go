package main

import (
	"github.com/oit-cyber/fiach/internal/graph"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

const goodZipHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func writeCollections(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "collections.csv")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// The collections file is hostile input: each broken rule refuses the whole
// file, and the error names the line and the rule but not the bytes.
func TestReadCollections_Rules(t *testing.T) {
	head := "zip_sha256,asset_id\n"
	other := strings.Repeat("b", 64)
	cases := map[string]string{
		"invalid UTF-8 asset ID": head + goodZipHash + ",WS-\xffENG-1\n",
		"NUL in asset ID":        head + goodZipHash + ",WS\x00-1\n",
		"DEL in asset ID":        head + goodZipHash + ",WS\x7f1\n",
		"C1 in asset ID":         head + goodZipHash + ",WS\u008512\n",
		"asset ID too long":      head + goodZipHash + "," + strings.Repeat("A", 65) + "\n",
		"empty asset ID":         head + goodZipHash + ",\n",
		"uppercase hash":         head + strings.ToUpper(goodZipHash) + ",WS-ENG-1\n",
		"short hash":             head + "abcd,WS-ENG-1\n",
		"repeated row":           head + goodZipHash + ",WS-ENG-1\n" + goodZipHash + ",WS-ENG-1\n",
		"repeated zip":           head + goodZipHash + ",WS-ENG-1\n" + goodZipHash + ",WS-ENG-2\n",
		"no rows":                head,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := readCollections(writeCollections(t, body))
			if err == nil {
				t.Fatal("the file was accepted")
			}
			for _, bad := range []string{"\xff", "\x00", "\x7f", "\u0085"} {
				if strings.Contains(err.Error(), bad) {
					t.Errorf("the error carries input bytes: %q", err)
				}
			}
		})
	}
	// Positive control: a valid file with two rows loads.
	refs, err := readCollections(writeCollections(t, head+goodZipHash+",WS-ENG-1\n"+other+",PLC-1\n"))
	if err != nil || len(refs) != 2 {
		t.Fatalf("valid file: refs=%v err=%v", refs, err)
	}
}

func TestReadCollections_NamesTheLine(t *testing.T) {
	_, err := readCollections(writeCollections(t, "zip_sha256,asset_id\n"+goodZipHash+",WS-ENG-1\n"+strings.Repeat("b", 64)+",WS-\xffX\n"))
	if err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Fatalf("error = %v, want one that names line 3", err)
	}
}

func TestReadCollections_SizeLimit(t *testing.T) {
	big := "zip_sha256,asset_id\n" + strings.Repeat("x", maxCollectionsBytes+1)
	if _, err := readCollections(writeCollections(t, big)); err == nil {
		t.Fatal("a file over the size limit was accepted")
	}
}

// FuzzReadCollections: any input is either accepted with refs that pass
// graph.CheckCollectionRef and have no repeated zip, or refused with an error
// that holds no byte of a control or invalid sequence from the input.
func FuzzReadCollections(f *testing.F) {
	f.Add([]byte("zip_sha256,asset_id\n" + goodZipHash + ",WS-ENG-1\n"))
	f.Add([]byte("zip_sha256,asset_id\n" + goodZipHash + ",WS-\xffENG-1\n"))
	f.Add([]byte("zip_sha256,asset_id\n" + goodZipHash + ",\"a\nb\"\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		p := filepath.Join(t.TempDir(), "c.csv")
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		refs, err := readCollections(p)
		if err != nil {
			if !utf8.ValidString(err.Error()) || strings.ContainsFunc(err.Error(), unicode.IsControl) {
				t.Fatalf("the error carries odd bytes: %q", err)
			}
			return
		}
		if len(refs) == 0 || len(refs) > maxCollectionRows {
			t.Fatalf("%d refs", len(refs))
		}
		seen := map[string]bool{}
		for _, r := range refs {
			if err := graph.CheckCollectionRef(r); err != nil || seen[r.ZipSHA256] {
				t.Fatalf("accepted a bad or repeated ref %q: %v", r.ZipSHA256, err)
			}
			seen[r.ZipSHA256] = true
		}
	})
}
