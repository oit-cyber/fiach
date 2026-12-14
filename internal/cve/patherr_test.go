package cve

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// oddName is a file name that an attacker or a careless operator could
// pick: a newline and a right-to-left override. Neither may reach an error
// text raw, and an error that names a path names it in its %q form.
const oddName = "a\nb\u202ec"

func checkNoRawPath(t *testing.T, site string, err error, target error, quoted string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: no error", site)
	}
	msg := err.Error()
	if strings.Contains(msg, "a\nb") || strings.ContainsRune(msg, '\u202e') {
		t.Errorf("%s: raw path in %q", site, msg)
	}
	if !errors.Is(err, target) {
		t.Errorf("%s: errors.Is(%v) = false for %q", site, target, msg)
	}
	if quoted != "" && !strings.Contains(msg, strconv.Quote(quoted)) {
		t.Errorf("%s: %q does not name the path with %%q", site, msg)
	}
}

func TestBundleOpenPathErrorIsEscaped(t *testing.T) {
	path := filepath.Join(t.TempDir(), oddName)
	_, err := Open(path, nil, nil)
	checkNoRawPath(t, "Open", err, fs.ErrNotExist, path)
}

func TestBundleEachPathErrorIsEscaped(t *testing.T) {
	// Each: the file is closed, so the rewind fails with a path error.
	f, err := os.Create(filepath.Join(t.TempDir(), oddName))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	b := &Bundle{f: f}
	_, err = b.Each(func(Record) error { return nil })
	checkNoRawPath(t, "Each", err, os.ErrClosed, "")
}

func TestBuildWriterPathErrorIsEscaped(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "cves", "2099", "0xxx")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	pad := strings.Repeat("a", 6000)
	doc := `{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2099-0001","state":"PUBLISHED"},` +
		`"containers":{"cna":{"affected":[{"vendor":"V","product":"p","defaultStatus":"affected"}],` +
		`"workarounds":[{"lang":"en","value":"` + pad + `"}]}}}`
	if err := os.WriteFile(filepath.Join(dir, "CVE-2099-0001.json"), []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}

	// A closed file as the writer: every write fails with a path error whose
	// path holds the odd name. A long record fails in lineWriter.write, and an
	// empty tree fails at the flush.
	closed := func() *os.File {
		f, err := os.Create(filepath.Join(t.TempDir(), oddName))
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		return f
	}
	_, err := Build(root, testCommit, testDate, closed())
	checkNoRawPath(t, "Build long record", err, os.ErrClosed, "")

	empty := t.TempDir()
	if err := os.MkdirAll(filepath.Join(empty, "cves"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err = Build(empty, testCommit, testDate, closed())
	checkNoRawPath(t, "Build flush", err, os.ErrClosed, "")

	// Positive control: the same trees build into a writer that works.
	for _, r := range []string{root, empty} {
		if _, err := Build(r, testCommit, testDate, io.Discard); err != nil {
			t.Fatalf("control Build: %v", err)
		}
	}
}
