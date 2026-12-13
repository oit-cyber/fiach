package cve

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
)

const aliasHeader = "source,publisher,name,cve_vendor,cve_product\n"

func stringsReader(s string) io.Reader { return strings.NewReader(s) }

func TestLoadAliases_Lookup(t *testing.T) {
	a, err := LoadAliases(stringsReader(aliasHeader + "software,Acme,Studio,Example Controls,exampleplc\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	v, p, ok := a.Lookup(" SOFTWARE", "acme ", "studio")
	if !ok || v != "Example Controls" || p != "exampleplc" {
		t.Fatalf("got %q %q %v", v, p, ok)
	}
	if _, _, ok := a.Lookup("software", "acme", "other"); ok {
		t.Fatal("unknown key found")
	}
	var nilA *Aliases
	if _, _, ok := nilA.Lookup("a", "b", "c"); ok {
		t.Fatal("nil table found a key")
	}
}

func TestLoadAliases_HeaderOnlyIsEmpty(t *testing.T) {
	a, err := LoadAliases(stringsReader(aliasHeader))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := a.Lookup("a", "b", "c"); ok {
		t.Fatal("empty table found a key")
	}
}

func TestLoadAliases_Rejects(t *testing.T) {
	secret := "SECRETCELL"
	cases := map[string]string{
		"empty file":     "",
		"wrong header":   "source,publisher,name,vendor,product\n",
		"short row":      aliasHeader + "a,b,c,d\n",
		"long row":       aliasHeader + "a,b,c,d,e,f\n",
		"empty cell":     aliasHeader + "a,b," + secret + ",,e\n",
		"blank cell":     aliasHeader + "a,b,  ,d,e\n",
		"duplicate key":  aliasHeader + "a,b," + secret + ",d,e\n A , B ," + secret + ",x,y\n",
		"blank line":     aliasHeader + "a,b,c,d,e\n\na,b,z,d,e\n",
		"bad quote":      aliasHeader + "a,b,\"" + secret + ",d,e\n",
		"invalid utf8":   aliasHeader + "a,b,\xff" + secret + ",d,e\n",
		"two boms":       "\xef\xbb\xbf\xef\xbb\xbf" + aliasHeader,
		"nul byte":       aliasHeader + "a,b,c" + secret + "\x00,d,e\n",
		"quoted newline": aliasHeader + "a,b,\"c\n" + secret + "\",d,e\n",
	}
	for name, in := range cases {
		_, err := LoadAliases(stringsReader(in))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if !errors.Is(err, ErrAliases) {
			t.Errorf("%s: error does not wrap ErrAliases: %v", name, err)
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: error carries cell bytes: %v", name, err)
		}
	}
	// Positive control: a clean file is accepted.
	if _, err := LoadAliases(stringsReader(aliasHeader + "a,b,c,d,e\n")); err != nil {
		t.Fatal(err)
	}
}

func TestLoadAliases_SizeLimit(t *testing.T) {
	row := "a,b,c,d,e\n"
	pad := strings.Repeat("x", MaxAliasBytes-len(aliasHeader)-len("a,b,")-len(",d,e\n"))
	atLimit := aliasHeader + "a,b," + pad + ",d,e\n"
	if len(atLimit) != MaxAliasBytes {
		t.Fatalf("setup: %d", len(atLimit))
	}
	if _, err := LoadAliases(stringsReader(atLimit)); err != nil {
		t.Fatalf("at limit: %v", err)
	}
	_, err := LoadAliases(stringsReader(atLimit + row))
	if !errors.Is(err, ErrAliases) {
		t.Fatalf("over limit: %v", err)
	}
}

func FuzzLoadAliases(f *testing.F) {
	f.Add(aliasHeader + "a,b,c,d,e\n")
	f.Add(aliasHeader)
	f.Add("")
	f.Add(aliasHeader + "a,b,\"c\n\",d,e\n")
	f.Add(aliasHeader + "debian,,openssl,openssl,openssl\n")
	f.Fuzz(func(t *testing.T, in string) {
		a, err := LoadAliases(strings.NewReader(in))
		if err != nil {
			if !errors.Is(err, ErrAliases) {
				t.Fatalf("error does not wrap ErrAliases: %v", err)
			}
			return
		}
		if a == nil {
			t.Fatal("nil table without error")
		}
	})
}

// SHA256 is the digest of the exact bytes that LoadAliases read.
func TestLoadAliases_SHA256NamesTheInputBytes(t *testing.T) {
	in := aliasHeader + "software,Acme,Studio,Example Controls,exampleplc\n"
	a, err := LoadAliases(stringsReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte(in))
	if got := a.SHA256(); got != hex.EncodeToString(want[:]) {
		t.Errorf("SHA256 = %q, want the SHA-256 of the input", got)
	}
	// Positive control: one changed byte gives another digest.
	b, err := LoadAliases(stringsReader(strings.Replace(in, "Studio", "Studiq", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if b.SHA256() == a.SHA256() {
		t.Error("control: a changed byte gives the same SHA256")
	}
	// No table gives the empty string, which the basis reads as "no alias file".
	var none *Aliases
	if got := none.SHA256(); got != "" {
		t.Errorf("nil table SHA256 = %q, want empty", got)
	}
}

// The Linux sources give no publisher, so a debian or rhel row may leave the
// publisher cell empty. Every other cell, and the publisher of every other
// source, stays required.
func TestLoadAliases_LinuxRowsNeedNoPublisher(t *testing.T) {
	a, err := LoadAliases(stringsReader(aliasHeader + "debian,,openssl,openssl,openssl\nrhel,,openssl-libs,openssl,openssl\n"))
	if err != nil {
		t.Fatalf("Linux rows: %v", err)
	}
	if v, p, ok := a.Lookup("debian", "", "openssl"); !ok || v != "openssl" || p != "openssl" {
		t.Errorf("debian lookup = %q %q %v", v, p, ok)
	}
	if _, _, ok := a.Lookup("rhel", "", "openssl-libs"); !ok {
		t.Error("rhel lookup failed")
	}
	// Controls: the publisher of another source and the other cells of a
	// Linux row stay required.
	for name, row := range map[string]string{
		"windows empty publisher": "windows.programs,,Example Editor,example,editor\n",
		"debian empty name":       "debian,,,openssl,openssl\n",
		"debian empty vendor":     "debian,,openssl,,openssl\n",
		"rhel empty product":      "rhel,,openssl,openssl,\n",
		"empty source":            ",,openssl,openssl,openssl\n",
	} {
		if _, err := LoadAliases(stringsReader(aliasHeader + row)); !errors.Is(err, ErrAliases) {
			t.Errorf("%s: err = %v, want ErrAliases", name, err)
		}
	}
}

// A spreadsheet program often saves CSV with a UTF-8 byte-order mark. The
// loader strips one mark, as the inventory and zone loaders do. The digest
// still names the exact input bytes, mark included.
func TestLoadAliases_StripsAByteOrderMark(t *testing.T) {
	in := "\xef\xbb\xbf" + aliasHeader + "software,Acme,Studio,Example Controls,exampleplc\n"
	a, err := LoadAliases(stringsReader(in))
	if err != nil {
		t.Fatalf("a file with a byte-order mark: %v", err)
	}
	if v, p, ok := a.Lookup("software", "Acme", "Studio"); !ok || v != "Example Controls" || p != "exampleplc" {
		t.Errorf("lookup = %q %q %v", v, p, ok)
	}
	want := sha256.Sum256([]byte(in))
	if a.SHA256() != hex.EncodeToString(want[:]) {
		t.Error("SHA256 does not name the input bytes with the mark")
	}
}
