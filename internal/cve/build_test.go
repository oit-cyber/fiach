package cve

import (
	"bytes"
	"compress/gzip"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	testCommit = "0123456789abcdef0123456789abcdef01234567"
	testDate   = "2099-04-05T00:00:00Z"
)

func gunzip(t testing.TB, b []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("gunzip: %v", err)
	}
	return out
}

// copyTree copies the synthetic cvelistV5 tree so a test can change it.
func copyTree(t testing.TB) string {
	t.Helper()
	dst := t.TempDir()
	src := filepath.Join("testdata", "cvelist")
	err := filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o750)
		}
		b, err := os.ReadFile(p) //nolint:gosec // test fixture tree
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), b, 0o600) //nolint:gosec // test temp dir
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

func TestBuild_SyntheticTree(t *testing.T) {
	var out bytes.Buffer
	end, err := Build(filepath.Join("testdata", "cvelist"), testCommit, testDate, &out)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	want, err := os.ReadFile(filepath.Join("testdata", "golden.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	got := gunzip(t, out.Bytes())
	if !bytes.Equal(got, want) {
		t.Fatalf("decompressed bundle differs from testdata/golden.jsonl\ngot:\n%s", got)
	}
	if end.End != Format || end.Records != 3 || end.Unparsed != 0 || end.Commit != testCommit || end.Date != testDate {
		t.Fatalf("End = %+v", end)
	}

	// The same tree gives the same bytes: the release key signs the file.
	var again bytes.Buffer
	if _, err := Build(filepath.Join("testdata", "cvelist"), testCommit, testDate, &again); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), again.Bytes()) {
		t.Fatal("two builds of one tree differ")
	}
	// Positive controls for the absence claims in the golden file.
	for _, absent := range []string{"CVE-2099-0002", "CVE-2099-0003", "Aktualisieren", "Bloquer", "NoAffectedADP"} {
		if bytes.Contains(got, []byte(absent)) {
			t.Errorf("bundle holds %q", absent)
		}
	}
	for _, present := range []string{"ExampleADP", "Update exampleplc", "Block TCP"} {
		if !bytes.Contains(got, []byte(present)) {
			t.Errorf("bundle lacks %q, so the absence checks above cannot fail", present)
		}
	}
}

func TestBuild_RefusesRecordOverLimit(t *testing.T) {
	root := copyTree(t)
	big := filepath.Join(root, "cves", "2099", "0xxx", "CVE-2099-0004.json")
	pad := strings.Repeat("a", MaxRecordBytes)
	doc := `{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2099-0004","state":"PUBLISHED"},` +
		`"containers":{"cna":{"x_pad":"` + pad + `"}}}`
	if err := os.WriteFile(big, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	_, err := Build(root, testCommit, testDate, &out)
	if !errors.Is(err, ErrLimit) {
		t.Fatalf("Build = %v, want ErrLimit", err)
	}
	if !strings.Contains(err.Error(), "cves/2099/0xxx/CVE-2099-0004.json") || strings.Contains(err.Error(), "aaaa") {
		t.Fatalf("error must name the relative path and no record bytes: %.200s", err)
	}

	// Positive control: the unchanged tree builds.
	if _, err := Build(copyTree(t), testCommit, testDate, io.Discard); err != nil {
		t.Fatalf("control Build: %v", err)
	}
}

func TestBuild_RefusesOutputRecordOverLimit(t *testing.T) {
	// The input file is under the limit. Build adds a "source" member to each
	// entry, so the output line is longer than the input file.
	root := copyTree(t)
	entry := `{"vendor":"Example Controls","product":"exampleplc","cpes":["` + strings.Repeat("c", 1<<10) + `"]}`
	n := (MaxRecordBytes - 4<<10) / (len(entry) + 1)
	doc := `{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2099-0005","state":"PUBLISHED"},` +
		`"containers":{"cna":{"affected":[` + strings.Repeat(entry+",", n) + entry + `]}}}`
	if len(doc) > MaxRecordBytes {
		t.Fatalf("input file is %d bytes, over the limit", len(doc))
	}
	p := filepath.Join(root, "cves", "2099", "0xxx", "CVE-2099-0005.json")
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Build(root, testCommit, testDate, io.Discard)
	if !errors.Is(err, ErrLimit) {
		t.Fatalf("Build = %v, want ErrLimit", err)
	}
}

func TestBuild_CountsUnparsed(t *testing.T) {
	root := copyTree(t)
	dir := filepath.Join(root, "cves", "2099", "0xxx")
	files := map[string]string{
		"CVE-2099-0006.json": `{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2099-0006"`, // cut
		"CVE-2099-0007.json": `{"dataType":"OTHER","cveMetadata":{"cveId":"CVE-2099-0007","state":"PUBLISHED"},"containers":{"cna":{"affected":[{"vendor":"v"}]}}}`,
		"CVE-2099-0008.json": `{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2099-0099","state":"PUBLISHED"},"containers":{"cna":{"affected":[{"vendor":"v"}]}}}`, // ID differs from the file name
		"CVE-2099-0009.json": `{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2099-0009","state":"PUBLISHED"},"containers":{"cna":{"affected":[{"cpes":"not-a-list"}]}}}`,
	}
	for name, doc := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	end, err := Build(root, testCommit, testDate, &out)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if end.Unparsed != len(files) || end.Records != 3 {
		t.Fatalf("End = %+v, want Unparsed %d and Records 3", end, len(files))
	}
	got := gunzip(t, out.Bytes())
	for _, id := range []string{"CVE-2099-0006", "CVE-2099-0007", "CVE-2099-0099", "CVE-2099-0009"} {
		if bytes.Contains(got, []byte(id)) {
			t.Errorf("bundle holds repaired or kept %s", id)
		}
	}
	if !bytes.HasSuffix(bytes.TrimSpace(got), []byte(`"unparsed":4}`)) {
		t.Errorf("end record does not carry the count: %s", got[bytes.LastIndexByte(bytes.TrimSpace(got), '\n')+1:])
	}
}

func TestBuild_RefusesDuplicateID(t *testing.T) {
	root := copyTree(t)
	src := filepath.Join(root, "cves", "2099", "0xxx", "CVE-2099-0001.json")
	b, err := os.ReadFile(src) //nolint:gosec // test path
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "cves", "2099", "1xxx"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "cves", "2099", "1xxx", "CVE-2099-0001.json"), b, 0o600); err != nil { //nolint:gosec // test temp dir
		t.Fatal(err)
	}
	if _, err := Build(root, testCommit, testDate, io.Discard); err == nil {
		t.Fatal("Build accepted two files for one CVE ID")
	}
}

func TestBuild_RefusesMissingCvesDir(t *testing.T) {
	if _, err := Build(t.TempDir(), testCommit, testDate, io.Discard); err == nil {
		t.Fatal("Build accepted a root with no cves/ directory")
	}
}

func TestBuild_RefusesSymlink(t *testing.T) {
	root := copyTree(t)
	link := filepath.Join(root, "cves", "2099", "0xxx", "CVE-2099-0011.json")
	if err := os.Symlink("/etc/passwd", link); err != nil {
		t.Skipf("symlink: %v", err)
	}
	if _, err := Build(root, testCommit, testDate, io.Discard); err == nil {
		t.Fatal("Build followed or ignored a symlink")
	}
}

func TestParseCVERecord(t *testing.T) {
	const head = `{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2099-0001","state":"PUBLISHED"},"containers":`
	tests := []struct {
		name string
		doc  string
		keep bool
		bad  bool
	}{
		{"kept", head + `{"cna":{"affected":[{"vendor":"v"}]}}}`, true, false},
		{"unknown members ignored", `{"zzz":1,` + head[1:] + `{"cna":{"affected":[{"vendor":"v","extra":{}}],"q":[]}}}`, true, false},
		{"adp only", head + `{"cna":{},"adp":[{"providerMetadata":{"shortName":"X"},"affected":[{"vendor":"v"}]}]}}`, true, false},
		{"no affected", head + `{"cna":{}}}`, false, false},
		{"rejected", strings.Replace(head, "PUBLISHED", "REJECTED", 1) + `{"cna":{"affected":[{"vendor":"v"}]}}}`, false, false},
		{"unknown state", strings.Replace(head, "PUBLISHED", "RESERVED", 1) + `{"cna":{"affected":[{"vendor":"v"}]}}}`, false, true},
		{"bad id", strings.Replace(head, "CVE-2099-0001", "CVE-99-1", 1) + `{"cna":{"affected":[{"vendor":"v"}]}}}`, false, true},
		{"duplicate member", head + `{"cna":{"affected":[{"vendor":"v","vendor":"w"}]}}}`, false, true},
		{"trailing data", head + `{"cna":{"affected":[{"vendor":"v"}]}}}{}`, false, true},
		{"not an object", `[]`, false, true},
		{"empty", ``, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, keep, err := parseCVERecord([]byte(tt.doc))
			if (err != nil) != tt.bad || keep != tt.keep {
				t.Fatalf("keep = %v, err = %v; want keep %v, bad %v", keep, err, tt.keep, tt.bad)
			}
		})
	}
}

// FuzzParseCVERecord checks that no cvelistV5 file makes the parser panic, and
// that a record it keeps survives the strict bundle decoder unchanged.
func FuzzParseCVERecord(f *testing.F) {
	seeds, err := filepath.Glob(filepath.Join("testdata", "cvelist", "cves", "*", "*", "*.json"))
	if err != nil || len(seeds) == 0 {
		f.Fatalf("no seed files: %v", err)
	}
	for _, p := range seeds {
		b, err := os.ReadFile(p) //nolint:gosec // fixed seed paths
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(`{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2099-0001","state":"PUBLISHED"},"containers":{"cna":{"affected":[{"vendor":"\ud800"}]}}}`))
	f.Add([]byte(strings.Repeat("[", 300)))
	f.Fuzz(func(t *testing.T, data []byte) {
		rec, keep, err := parseCVERecord(data)
		if err != nil || !keep {
			return
		}
		if !idPattern.MatchString(rec.ID) || len(rec.Affected) == 0 {
			t.Fatalf("kept an invalid record: %+v", rec)
		}
		line, err := json.Marshal(rec)
		if err != nil {
			t.Fatalf("kept record does not encode: %v", err)
		}
		var back Record
		if err := json.Unmarshal(line, &back, json.RejectUnknownMembers(true)); err != nil {
			t.Fatalf("bundle reader refuses a record that Build writes: %v", err)
		}
		// Compare the encoded form: an empty list parses to an empty slice and
		// reads back as nil, and the bundle drops both.
		again, err := json.Marshal(back)
		if err != nil || !bytes.Equal(line, again) {
			t.Fatalf("record changed on the round trip")
		}
	})
}

func TestBuild_EscapesPathsInErrors(t *testing.T) {
	root := copyTree(t)
	dirName := "x\u202eevil\nname"
	dir := filepath.Join(root, "cves", "2099", dirName)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Skipf("file system refuses the name: %v", err)
	}
	pad := strings.Repeat("a", MaxRecordBytes)
	doc := `{"dataType":"CVE_RECORD","x":"` + pad + `"}`
	if err := os.WriteFile(filepath.Join(dir, "CVE-2099-0013.json"), []byte(doc), 0o600); err != nil { //nolint:gosec // test temp dir
		t.Fatal(err)
	}
	_, err := Build(root, testCommit, testDate, io.Discard)
	if !errors.Is(err, ErrLimit) {
		t.Fatalf("Build = %v, want ErrLimit", err)
	}
	// Positive control: the raw name holds the bytes that the error must not.
	for _, raw := range []string{"\u202e", "\n"} {
		if !strings.Contains(dirName, raw) {
			t.Fatalf("control: the raw name lacks %q", raw)
		}
		if strings.Contains(err.Error(), raw) {
			t.Errorf("error holds a raw %q: %q", raw, err.Error())
		}
	}
	if !strings.Contains(err.Error(), `\u202e`) {
		t.Errorf("error does not name the escaped path: %q", err.Error())
	}
}

func TestBuild_RefusesBadMeta(t *testing.T) {
	for name, a := range map[string][2]string{
		"short commit": {"abc", testDate},
		"bad date":     {testCommit, "2099-04-05"},
	} {
		if _, err := Build(filepath.Join("testdata", "cvelist"), a[0], a[1], io.Discard); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: Build = %v, want ErrFormat", name, err)
		}
	}
}
