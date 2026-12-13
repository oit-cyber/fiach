package cve

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/oit-cyber/fiach/internal/sshsig"
	"github.com/oit-cyber/fiach/internal/sshsig/sshsigtest"
)

const (
	recA = `{"id":"CVE-2099-0001","affected":[{"source":"cna","vendor":"Example Controls","product":"exampleplc"}]}`
	recB = `{"id":"CVE-2099-0002","affected":[{"source":"cna","vendor":"Example Controls","product":"examplehmi"}]}`
	endN = `{"end":"fiach.cve.v1","records":%d,"commit":"0123456789abcdef0123456789abcdef01234567","date":"2099-04-05T00:00:00Z","unparsed":0}`
)

func endLine(n int) string {
	return strings.Replace(endN, "%d", strconv.Itoa(n), 1)
}

func gz(t testing.TB, plain string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func keys(t testing.TB) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// signedBundle writes lines as a gzip file, signs it and returns its path.
func signedBundle(t testing.TB, plain string) (path string, sig []byte, pub ed25519.PublicKey) {
	t.Helper()
	pub, priv := keys(t)
	body := gz(t, plain)
	path = filepath.Join(t.TempDir(), "cve.jsonl.gz")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return path, sshsigtest.Sign(t, priv, Namespace, body), pub
}

func goodPlain() string { return recA + "\n" + recB + "\n" + endLine(2) + "\n" }

func openGood(t testing.TB, plain string) *Bundle {
	t.Helper()
	path, sig, pub := signedBundle(t, plain)
	b, err := Open(path, sig, pub)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { b.Close() }) //nolint:errcheck,gosec // test cleanup
	return b
}

func collect(b *Bundle) ([]Record, End, error) {
	var recs []Record
	end, err := b.Each(func(r Record) error { recs = append(recs, r); return nil })
	return recs, end, err
}

func TestOpen_AcceptsGoodSignature(t *testing.T) {
	b := openGood(t, goodPlain())
	recs, end, err := collect(b)
	if err != nil {
		t.Fatalf("Each: %v", err)
	}
	if len(recs) != 2 || recs[0].ID != "CVE-2099-0001" || recs[1].Affected[0].Product != "examplehmi" {
		t.Fatalf("records = %+v", recs)
	}
	if end.End != Format || end.Records != 2 || end.Commit != "0123456789abcdef0123456789abcdef01234567" || end.Date != "2099-04-05T00:00:00Z" {
		t.Fatalf("End = %+v", end)
	}
}

func TestOpen_RefusesWrongNamespace(t *testing.T) {
	pub, priv := keys(t)
	body := gz(t, goodPlain())
	path := filepath.Join(t.TempDir(), "b.gz")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	sig := sshsigtest.Sign(t, priv, "fiach-release@oit-cyber", body)
	if _, err := Open(path, sig, pub); !errors.Is(err, sshsig.ErrNamespace) {
		t.Fatalf("Open = %v, want ErrNamespace", err)
	}
}

func TestOpen_RefusesUnsigned(t *testing.T) {
	path, sig, pub := signedBundle(t, goodPlain())
	for name, s := range map[string][]byte{"nil": nil, "empty": {}, "garbage": []byte("not a signature")} {
		if _, err := Open(path, s, pub); !errors.Is(err, sshsig.ErrMalformed) {
			t.Errorf("%s: Open = %v, want ErrMalformed", name, err)
		}
	}
	// Positive control: the real signature opens the same file.
	b, err := Open(path, sig, pub)
	if err != nil {
		t.Fatalf("control Open: %v", err)
	}
	b.Close() //nolint:errcheck,gosec // test cleanup
}

func TestOpen_RefusesWrongKeyAndChangedFile(t *testing.T) {
	path, sig, pub := signedBundle(t, goodPlain())
	other, _ := keys(t)
	if _, err := Open(path, sig, other); !errors.Is(err, sshsig.ErrWrongKey) {
		t.Errorf("wrong key: Open = %v, want ErrWrongKey", err)
	}
	body, err := os.ReadFile(path) //nolint:gosec // test path
	if err != nil {
		t.Fatal(err)
	}
	body[len(body)/2] ^= 1
	if err := os.WriteFile(path, body, 0o600); err != nil { //nolint:gosec // test temp dir
		t.Fatal(err)
	}
	if _, err := Open(path, sig, pub); !errors.Is(err, sshsig.ErrBadSignature) {
		t.Errorf("changed file: Open = %v, want ErrBadSignature", err)
	}
}

func TestOpen_RefusesMissingAndNonRegularFile(t *testing.T) {
	_, sig, pub := signedBundle(t, goodPlain())
	if _, err := Open(filepath.Join(t.TempDir(), "none"), sig, pub); err == nil {
		t.Error("Open accepted a missing file")
	}
	if _, err := Open(t.TempDir(), sig, pub); err == nil {
		t.Error("Open accepted a directory")
	}
}

func TestOpen_RefusesFileOverLimit(t *testing.T) {
	old := maxBundleBytes
	maxBundleBytes = 64
	t.Cleanup(func() { maxBundleBytes = old })
	path, sig, pub := signedBundle(t, goodPlain())
	if _, err := Open(path, sig, pub); !errors.Is(err, ErrLimit) {
		t.Fatalf("Open = %v, want ErrLimit", err)
	}
}

func TestEach_RefusesCutBundle(t *testing.T) {
	_, _, err := collect(openGood(t, recA+"\n"+recB+"\n"))
	if !errors.Is(err, ErrFormat) {
		t.Fatalf("Each(no end record) = %v, want ErrFormat", err)
	}
	// Cut mid-line: the last line has no newline.
	_, _, err = collect(openGood(t, recA+"\n"+recB[:20]))
	if !errors.Is(err, ErrFormat) {
		t.Fatalf("Each(cut line) = %v, want ErrFormat", err)
	}
	// Empty stream.
	_, _, err = collect(openGood(t, ""))
	if !errors.Is(err, ErrFormat) {
		t.Fatalf("Each(empty) = %v, want ErrFormat", err)
	}
}

func TestEach_RefusesCountMismatch(t *testing.T) {
	for name, plain := range map[string]string{
		"end claims more":  recA + "\n" + recB + "\n" + endLine(3) + "\n",
		"end claims fewer": recA + "\n" + recB + "\n" + endLine(1) + "\n",
	} {
		if _, _, err := collect(openGood(t, plain)); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: Each = %v, want ErrFormat", name, err)
		}
	}
}

func TestEach_RefusesEndMisplaced(t *testing.T) {
	for name, plain := range map[string]string{
		"repeated":       recA + "\n" + endLine(1) + "\n" + endLine(1) + "\n",
		"not last":       recA + "\n" + endLine(1) + "\n" + recB + "\n",
		"wrong format":   recA + "\n" + strings.Replace(endLine(1), Format, "fiach.cve.v2", 1) + "\n",
		"blank line":     recA + "\n\n" + endLine(1) + "\n",
		"end unknown":    recA + "\n" + strings.Replace(endLine(1), `"unparsed":0`, `"unparsed":0,"x":1`, 1) + "\n",
		"negative count": recA + "\n" + strings.Replace(endLine(1), `"records":1`, `"records":-1`, 1) + "\n",
	} {
		if _, _, err := collect(openGood(t, plain)); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: Each = %v, want ErrFormat", name, err)
		}
	}
}

func TestEach_RefusesUnknownMember(t *testing.T) {
	bad := strings.Replace(recA, `"id":`, `"extra":1,"id":`, 1)
	_, _, err := collect(openGood(t, bad+"\n"+endLine(1)+"\n"))
	if !errors.Is(err, ErrFormat) {
		t.Fatalf("Each(unknown member) = %v, want ErrFormat", err)
	}
	if strings.Contains(err.Error(), "extra") {
		t.Fatalf("error carries record bytes: %v", err)
	}
	// Positive control: the same line without the extra member passes.
	if _, _, err := collect(openGood(t, recA+"\n"+endLine(1)+"\n")); err != nil {
		t.Fatalf("control: %v", err)
	}
}

func TestEach_RefusesLineOverLimit(t *testing.T) {
	long := `{"id":"CVE-2099-0001","references":["` + strings.Repeat("a", MaxRecordBytes) + `"]}`
	_, _, err := collect(openGood(t, long+"\n"+endLine(1)+"\n"))
	if !errors.Is(err, ErrLimit) {
		t.Fatalf("Each(long line) = %v, want ErrLimit", err)
	}
	if !strings.Contains(err.Error(), "line 1") || strings.Contains(err.Error(), "aaaa") {
		t.Fatalf("error must name the line and no bytes: %.200s", err)
	}
}

func TestEach_RefusesDecompressedOverLimit(t *testing.T) {
	// A long repeated value compresses to a few hundred bytes. Set the cap
	// between the compressed and the decompressed size, so only the cap on
	// the decompressed stream can fire.
	rec := `{"id":"CVE-2099-0001","references":["` + strings.Repeat("a", 1<<20) + `"]}`
	plain := rec + "\n" + endLine(1) + "\n"
	path, sig, pub := signedBundle(t, plain)
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() > 4<<10 || len(plain) < 1<<20 {
		t.Fatalf("fixture: compressed %d bytes, decompressed %d bytes", st.Size(), len(plain))
	}
	b, err := Open(path, sig, pub)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close() //nolint:errcheck,gosec // test cleanup

	old := maxBundleBytes
	t.Cleanup(func() { maxBundleBytes = old })
	maxBundleBytes = 64 << 10
	_, _, err = collect(b)
	if !errors.Is(err, ErrLimit) || !strings.Contains(err.Error(), "decompressed") {
		t.Fatalf("Each = %v, want ErrLimit from the decompressed cap", err)
	}

	// Positive control: with the real cap the same file reads cleanly.
	maxBundleBytes = old
	if _, _, err := collect(b); err != nil {
		t.Fatalf("control: %v", err)
	}
}

func TestEach_RefusesRecordWithoutID(t *testing.T) {
	for name, rec := range map[string]string{
		"empty object": `{}`,
		"bad ID":       `{"id":"CVE-99-1"}`,
		"lowercase":    `{"id":"cve-2099-0001"}`,
	} {
		called := false
		b := openGood(t, rec+"\n"+endLine(1)+"\n")
		_, err := b.Each(func(Record) error { called = true; return nil })
		if !errors.Is(err, ErrFormat) || called {
			t.Errorf("%s: Each = %v, fn called %v; want ErrFormat and no call", name, err, called)
		}
	}
	if _, _, err := collect(openGood(t, recA+"\n"+endLine(1)+"\n")); err != nil {
		t.Fatalf("control: %v", err)
	}
}

func TestEach_RefusesBadEndMeta(t *testing.T) {
	good := endLine(1)
	for name, bad := range map[string]string{
		"empty commit":     strings.Replace(good, testCommit, "", 1),
		"short commit":     strings.Replace(good, testCommit, testCommit[:39], 1),
		"uppercase commit": strings.Replace(good, testCommit, strings.ToUpper(testCommit), 1),
		"empty date":       strings.Replace(good, testDate, "", 1),
		"date only":        strings.Replace(good, testDate, "2099-04-05", 1),
		"offset date":      strings.Replace(good, testDate, "2099-04-05T00:00:00+10:00", 1),
	} {
		if bad == good {
			t.Fatalf("%s: the replacement changed nothing", name)
		}
		if _, _, err := collect(openGood(t, recA+"\n"+bad+"\n")); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: Each = %v, want ErrFormat", name, err)
		}
	}
	if _, _, err := collect(openGood(t, recA+"\n"+good+"\n")); err != nil {
		t.Fatalf("control: %v", err)
	}
}

func TestEach_RefusesNotGzip(t *testing.T) {
	pub, priv := keys(t)
	body := []byte(goodPlain()) // signed but not compressed
	path := filepath.Join(t.TempDir(), "b")
	if err := os.WriteFile(path, body, 0o600); err != nil { //nolint:gosec // test temp dir
		t.Fatal(err)
	}
	b, err := Open(path, sshsigtest.Sign(t, priv, Namespace, body), pub)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close() //nolint:errcheck,gosec // test cleanup
	if _, _, err := collect(b); !errors.Is(err, ErrFormat) {
		t.Fatalf("Each(not gzip) = %v, want ErrFormat", err)
	}
}

func TestEach_StopsOnCallbackError(t *testing.T) {
	b := openGood(t, goodPlain())
	stop := errors.New("stop")
	n := 0
	_, err := b.Each(func(Record) error { n++; return stop })
	if !errors.Is(err, stop) || n != 1 {
		t.Fatalf("Each = %v after %d calls, want stop after 1", err, n)
	}
}

// changeGzipMTime sets header bytes 4..7 (MTIME). gzip ignores them, so every
// record still decodes and only the digest tells the difference.
func changeGzipMTime(t testing.TB, path string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY, 0) //nolint:gosec // test path
	if err != nil {
		t.Fatal(err)
	}
	_, werr := f.WriteAt([]byte{0x7f}, 4)
	if err := errors.Join(werr, f.Close()); err != nil {
		t.Fatal(err)
	}
}

func TestEach_RefusesFileChangedAfterOpen(t *testing.T) {
	path, sig, pub := signedBundle(t, goodPlain())
	b, err := Open(path, sig, pub)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close() //nolint:errcheck,gosec // test cleanup

	// Positive control: an unchanged file passes, and twice.
	for i := range 2 {
		if _, _, err := collect(b); err != nil {
			t.Fatalf("control pass %d: %v", i, err)
		}
	}

	changeGzipMTime(t, path)

	_, _, err = collect(b)
	if !errors.Is(err, ErrDigest) {
		t.Fatalf("Each(changed file) = %v, want ErrDigest", err)
	}
}

func TestEach_CallsFnBeforeDigestCheck(t *testing.T) {
	// This test pins the documented behaviour: fn sees records before Each
	// knows the digest, so a caller acts only after Each returns nil.
	path, sig, pub := signedBundle(t, goodPlain())
	b, err := Open(path, sig, pub)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close() //nolint:errcheck,gosec // test cleanup
	changeGzipMTime(t, path)
	n := 0
	_, err = b.Each(func(Record) error { n++; return nil })
	if !errors.Is(err, ErrDigest) || n != 2 {
		t.Fatalf("Each = %v after %d records, want ErrDigest after 2", err, n)
	}
}

func TestBuildThenOpen(t *testing.T) {
	var out bytes.Buffer
	if _, err := Build(filepath.Join("testdata", "cvelist"), testCommit, testDate, &out); err != nil {
		t.Fatal(err)
	}
	pub, priv := keys(t)
	path := filepath.Join(t.TempDir(), "cve.jsonl.gz")
	if err := os.WriteFile(path, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := Open(path, sshsigtest.Sign(t, priv, Namespace, out.Bytes()), pub)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close() //nolint:errcheck,gosec // test cleanup
	recs, end, err := collect(b)
	if err != nil || len(recs) != 3 || end.Records != 3 {
		t.Fatalf("Each = %d records, %+v, %v", len(recs), end, err)
	}
	if got := recs[0].Affected[1].Source; got != "ExampleADP" {
		t.Fatalf("ADP source = %q", got)
	}
	if recs[2].ID != "CVE-2099-10000" {
		t.Fatalf("last record = %q, want numeric order", recs[2].ID)
	}
}

// FuzzEach feeds arbitrary decompressed lines through Open and Each. An
// accepted bundle must hold exactly the count its end record claims.
func FuzzEach(f *testing.F) {
	f.Add([]byte(goodPlain()))
	f.Add([]byte(recA + "\n"))
	f.Add([]byte(endLine(0) + "\n"))
	f.Add([]byte("\n\n{}\n[]\n\xff\n"))
	f.Add([]byte(strings.Repeat("{", 200)))
	f.Add([]byte(recA + "\n" + endLine(1) + "\n" + endLine(1) + "\n"))

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	path := filepath.Join(f.TempDir(), "fuzz.gz")
	f.Fuzz(func(t *testing.T, plain []byte) {
		body := gz(t, string(plain))
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		b, err := Open(path, sshsigtest.Sign(t, priv, Namespace, body), pub)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer b.Close() //nolint:errcheck,gosec // test cleanup
		n := 0
		end, err := b.Each(func(Record) error { n++; return nil })
		if err != nil {
			return
		}
		if end.Records != n || end.End != Format {
			t.Fatalf("accepted bundle with %d records and End %+v", n, end)
		}
	})
}

// SHA256 names the exact bytes that Open verified, so two bundles from one
// commit with other records have other digests.
func TestBundle_SHA256NamesTheVerifiedBytes(t *testing.T) {
	path, sig, pub := signedBundle(t, goodPlain())
	b, err := Open(path, sig, pub)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() }) //nolint:errcheck,gosec // test cleanup
	raw, err := os.ReadFile(path)   //nolint:gosec // test path
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(raw)
	if got := b.SHA256(); got != hex.EncodeToString(want[:]) {
		t.Errorf("SHA256 = %q, want the SHA-256 of the file bytes", got)
	}
	// Positive control: the same commit with one record fewer gives another digest.
	other := openGood(t, recA+"\n"+endLine(1)+"\n")
	if other.SHA256() == b.SHA256() {
		t.Error("control: two different bundles of one commit report the same SHA256")
	}
}
