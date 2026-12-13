package velociraptor

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"
)

// Synthetic, real-shaped: the layout and fields of a Velociraptor 0.77.4
// offline collection, with invented host values.
const (
	yaraArtifact     = "Custom.Fiach.YaraHits"
	sampleClientInfo = `{"Hostname":"ws-eng-01","OS":"windows","HostID":"0f8c2a6e-1b7d-4e3a-9c55-2d4f6a8b0c1e","IsAdmin":true,"Fqdn":"ws-eng-01.plant.example","ClientStart":"2026-12-12T09:00:00Z","Exe":"C:\\triage\\collector.exe"}`
	sampleRules      = `rule R1 { strings: $a = "x" condition: $a }`
	sampleContext    = `{"session_id":"F.DCEIQJH8NSSHQ","request":{"artifacts":["Custom.Fiach.YaraHits"],` +
		`"specs":[{"artifact":"Custom.Fiach.YaraHits","parameters":{"env":[{"key":"Glob","value":"C:\\**"},{"key":"Rules","value":"rule R1 { strings: $a = \"x\" condition: $a }"}]}}]},` +
		`"create_time":1797074254897412226,"total_collected_rows":3,"state":2,"query_stats":[{"duration":5,"log_rows":1},{"duration":9,"names_with_response":["Custom.Fiach.YaraHits"],"log_rows":2,"result_rows":3}]}`
	sampleHitRows = `{"Fqdn":"ws-eng-01.plant.example","Rule":"R1","TargetKind":"file","FilePath":"C:\\x.exe","FileSHA256":"` + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + `"}` + "\n" +
		`{"Fqdn":"ws-eng-01.plant.example","Rule":"R1","TargetKind":"file","FilePath":"C:\\y.exe","FileSHA256":"` + "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" + `"}` + "\n"
	sentinelLine = `{"FiachEnd":"fiach.end.v1"}` + "\n"
	sampleRows   = sampleHitRows + sentinelLine
	sampleLog    = `{"_ts":1,"level":"DEFAULT","message":"Starting collection of Custom.Fiach.YaraHits\n"}` + "\n" +
		`{"_ts":2,"level":"DEFAULT","message":"Collected 3 rows for Custom.Fiach.YaraHits\n"}` + "\n"
)

type zentry struct {
	name   string
	body   string
	flags  uint16
	method uint16
	mode   fs.FileMode
}

// Indexes into sampleEntries, for edits.
const (
	eIndex = iota
	eRows
	eOther
	eLog
	eContext
	eRequests
	eClientInfo
	eUpload
)

func sampleEntries() []zentry {
	return []zentry{
		eIndex:      {name: "results/Custom.Fiach.YaraHits.json.index", body: "\x00\x00\x00\x00\x00\x00\x00\x00"},
		eRows:       {name: "results/Custom.Fiach.YaraHits.json", body: sampleRows},
		eOther:      {name: "results/Windows.Attack.ParentProcess.json", body: ""},
		eLog:        {name: "log.json", body: sampleLog},
		eContext:    {name: "collection_context.json", body: sampleContext},
		eRequests:   {name: "requests.json", body: `{}`},
		eClientInfo: {name: "client_info.json", body: sampleClientInfo},
		eUpload:     {name: "uploads/auto/C%3A/x.exe", body: "MZ"},
	}
}

func without(es []zentry, i int) []zentry { return slices.Delete(slices.Clone(es), i, i+1) }

func buildZip(t testing.TB, entries []zentry) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	w.RegisterCompressor(99, func(out io.Writer) (io.WriteCloser, error) { return nopCloser{out}, nil })
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: e.method, Flags: e.flags}
		if e.method == 0 {
			h.Method = zip.Deflate
		}
		if e.mode != 0 {
			h.SetMode(e.mode)
		}
		f, err := w.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(f, e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }

func read(t testing.TB, z []byte, lim CollectionLimits) (*Collection, error) {
	t.Helper()
	return ReadCollection(bytes.NewReader(z), int64(len(z)), []string{yaraArtifact}, lim)
}

func mustRead(t *testing.T, es []zentry) *Collection {
	t.Helper()
	c, err := read(t, buildZip(t, es), DefaultCollectionLimits)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestReadCollection_Sample(t *testing.T) {
	c := mustRead(t, sampleEntries())
	if c.Host.Hostname != "ws-eng-01" || c.Host.Fqdn != "ws-eng-01.plant.example" || !c.Host.IsAdmin ||
		c.Host.HostID != "0f8c2a6e-1b7d-4e3a-9c55-2d4f6a8b0c1e" || c.Host.OS != "windows" {
		t.Errorf("host = %+v", c.Host)
	}
	if want := time.Unix(0, 1797074254897412226).UTC(); !c.CreatedAt.Equal(want) || c.CreatedAt.Location() != time.UTC {
		t.Errorf("created = %v, want %v", c.CreatedAt, want)
	}
	if c.SessionID != "F.DCEIQJH8NSSHQ" || c.DeclaredRows != 3 || c.CountedRows != 3 {
		t.Errorf("session=%q declared=%d counted=%d", c.SessionID, c.DeclaredRows, c.CountedRows)
	}
	a, ok := c.Results[yaraArtifact]
	if !ok || string(a.Raw) != sampleRows || string(a.Rows) != sampleHitRows || !a.Ended {
		t.Errorf("artifact = %+v", a)
	}
	if _, ok := c.Results["Windows.Attack.ParentProcess"]; ok {
		t.Error("returned an artifact that was not asked for")
	}
	// The report must say what it did not read.
	if !slices.Equal(c.Unread, []string{"Windows.Attack.ParentProcess"}) {
		t.Errorf("unread = %q", c.Unread)
	}
	if c.Params[yaraArtifact]["Rules"] != sampleRules {
		t.Errorf("rules = %q", c.Params[yaraArtifact]["Rules"])
	}
	if gaps := c.Gaps(); len(gaps) != 0 {
		t.Errorf("gaps = %q, want none", gaps)
	}
}

// Each way a collection can be incomplete is named in Gaps. Velociraptor
// 0.77.4 records none of these as a status: a timeout exits 0 with state 2,
// and errors appear only in log.json, some at level DEFAULT.
func TestCollection_Gaps(t *testing.T) {
	edit := func(i int, body string) []zentry {
		es := sampleEntries()
		es[i].body = body
		return es
	}
	cases := map[string]struct {
		es   []zentry
		want string
	}{
		"not admin":                   {edit(eClientInfo, strings.Replace(sampleClientInfo, `"IsAdmin":true`, `"IsAdmin":false`, 1)), GapNotAdmin},
		"error log line":              {edit(eLog, sampleLog+`{"_ts":3,"level":"ERROR","message":"boom\n"}`+"\n"), GapErrorLogged},
		"error text at level DEFAULT": {edit(eLog, sampleLog+`{"_ts":3,"level":"DEFAULT","message":"ERROR:yara: syntax error\n"}`+"\n"), GapErrorLogged},
		"no end row (timeout or cut)": {edit(eRows, sampleHitRows), GapNoEndRow},
		"artifact not collected":      {without(sampleEntries(), eRows), GapArtifactMissing},
		"total rows differ":           {edit(eContext, strings.Replace(sampleContext, `"total_collected_rows":3`, `"total_collected_rows":4`, 1)), GapTotalRows},
		"no query statistics":         {edit(eContext, strings.Replace(sampleContext, `"query_stats"`, `"other_stats"`, 1)), GapNoQueryStats},
		"artifact not in request":     {edit(eContext, strings.Replace(sampleContext, `"artifacts":["Custom.Fiach.YaraHits"]`, `"artifacts":["Other"]`, 1)), GapNotRequested},
		"artifact rows differ":        {edit(eContext, strings.Replace(sampleContext, `"result_rows":3`, `"result_rows":2`, 1)), GapArtifactRows},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			gaps := mustRead(t, c.es).Gaps()
			if !slices.Contains(gaps, c.want) {
				t.Fatalf("gaps = %q, want %q", gaps, c.want)
			}
		})
	}
}

func TestReadCollection_Rejects(t *testing.T) {
	edit := func(f func([]zentry) []zentry) []byte { return buildZip(t, f(sampleEntries())) }
	add := func(e zentry) []byte { return buildZip(t, append(sampleEntries(), e)) }
	cases := map[string]struct {
		zip  []byte
		want error
	}{
		"not a zip":            {[]byte("PK\x03\x04 not really"), ErrBadCollection},
		"duplicate entry name": {add(zentry{name: "results/Custom.Fiach.YaraHits.json"}), ErrBadCollection},
		"parent path in name":  {add(zentry{name: "uploads/../../etc/x"}), ErrBadCollection},
		"absolute name":        {add(zentry{name: "/etc/x"}), ErrBadCollection},
		"backslash in name":    {add(zentry{name: `uploads\x`}), ErrBadCollection},
		"name not UTF-8":       {add(zentry{name: "uploads/\xff\xfe"}), ErrBadCollection},
		"empty path element":   {add(zentry{name: "results//Custom.Fiach.YaraHits.json"}), ErrBadCollection},
		"dot path element":     {add(zentry{name: "results/./Custom.Fiach.YaraHits.json"}), ErrBadCollection},
		"leading dot element":  {add(zentry{name: "./results/Custom.Fiach.YaraHits.json"}), ErrBadCollection},
		"directory entry":      {add(zentry{name: "uploads/auto/"}), ErrBadCollection},
		"names equal but case": {add(zentry{name: "RESULTS/custom.fiach.yarahits.json"}), ErrBadCollection},
		// A second, differently escaped name for the same artifact could hide
		// a cut file behind a complete one.
		"second name for an artifact": {add(zentry{name: "results/Custom%2EFiach.YaraHits.json", body: sampleRows}), ErrBadCollection},
		"escape other than %2F":       {add(zentry{name: "results/Other%41.json"}), ErrBadCollection},
		"symlink entry":               {add(zentry{name: "uploads/link", body: "/etc/passwd", mode: fs.ModeSymlink | 0o777}), ErrBadCollection},
		"encrypted entry": {edit(func(es []zentry) []zentry {
			es[eRows].flags = 0x1
			return es
		}), ErrEncrypted},
		// The entry is one Fiach never reads: only the method check sees it.
		"unsupported method": {edit(func(es []zentry) []zentry {
			es[eUpload].method = 99
			return es
		}), ErrBadCollection},
		"encrypted container": {buildZip(t, []zentry{
			{name: "metadata.json", body: `{"EncryptedPass":"x"}`},
			{name: "data.zip", body: "x"},
		}), ErrEncrypted},
		"no client_info.json": {buildZip(t, without(sampleEntries(), eClientInfo)), ErrBadCollection},
		// An entry Fiach never reads, so only the size sum can see it.
		"compressed sizes exceed the zip": {patchCompressedSize(t, buildZip(t, sampleEntries()), "uploads/auto/C%3A/x.exe", 1<<30), ErrBadCollection},
		"no collection_context.json":      {buildZip(t, without(sampleEntries(), eContext)), ErrBadCollection},
		"no log.json":                     {buildZip(t, without(sampleEntries(), eLog)), ErrBadCollection},
		"client_info not JSON": {edit(func(es []zentry) []zentry {
			es[eClientInfo].body = "{"
			return es
		}), ErrBadCollection},
		"log line not JSON": {edit(func(es []zentry) []zentry {
			es[eLog].body = sampleLog + "not json\n"
			return es
		}), ErrBadCollection},
		"duplicate parameter": {edit(func(es []zentry) []zentry {
			es[eContext].body = strings.Replace(sampleContext, `{"key":"Glob","value":"C:\\**"}`, `{"key":"Rules","value":"other"}`, 1)
			return es
		}), ErrBadCollection},
		"results file without final newline": {edit(func(es []zentry) []zentry {
			es[eRows].body = strings.TrimSuffix(sampleRows, "\n")
			return es
		}), ErrBadCollection},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := read(t, c.zip, DefaultCollectionLimits); !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}
}

func TestReadCollection_Limits(t *testing.T) {
	z := buildZip(t, sampleEntries())
	lim := DefaultCollectionLimits
	lim.MaxEntries = len(sampleEntries()) - 1
	if _, err := read(t, z, lim); !errors.Is(err, ErrTooLarge) {
		t.Errorf("entries: err = %v", err)
	}
	lim = DefaultCollectionLimits
	lim.MaxFileBytes = int64(len(sampleRows)) - 1
	if _, err := read(t, z, lim); !errors.Is(err, ErrTooLarge) {
		t.Errorf("file bytes: err = %v", err)
	}
	// Control: the limits exactly at the sample's size pass.
	lim = DefaultCollectionLimits
	lim.MaxEntries = len(sampleEntries())
	lim.MaxFileBytes = int64(len(sampleContext))
	if _, err := read(t, z, lim); err != nil {
		t.Errorf("limits at the sample size: %v", err)
	}
}

// A small entry that inflates far beyond its compressed size is refused by
// the ratio cap, even when it is under the byte limit.
func TestReadCollection_RatioCap(t *testing.T) {
	es := sampleEntries()
	es[eOther].body = strings.Repeat("{}\n", 1<<20) // 3 MiB that deflates to a few KiB
	lim := DefaultCollectionLimits
	lim.MaxFileBytes = 64 << 20
	if _, err := read(t, buildZip(t, es), lim); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v", err)
	}
	// Control: the same entry passes with a cap above its ratio.
	lim.MaxRatio = 2000
	if _, err := read(t, buildZip(t, es), lim); err != nil {
		t.Fatalf("control: %v", err)
	}
}

func TestReadCollection_ErrorsDoNotCopyNames(t *testing.T) {
	es := append(sampleEntries(), zentry{name: "uploads/../zzMARKERzz"})
	_, err := read(t, buildZip(t, es), DefaultCollectionLimits)
	if !errors.Is(err, ErrBadCollection) || strings.Contains(err.Error(), "zzMARKERzz") {
		t.Fatalf("err = %v", err)
	}
}

func FuzzReadCollection(f *testing.F) {
	f.Add(buildZip(f, sampleEntries()))
	f.Fuzz(func(t *testing.T, data []byte) {
		lim := DefaultCollectionLimits
		lim.MaxFileBytes = 1 << 20
		c, err := ReadCollection(bytes.NewReader(data), int64(len(data)), []string{yaraArtifact}, lim)
		if err != nil {
			return
		}
		for _, a := range c.Results {
			if !bytes.HasPrefix(a.Raw, a.Rows) {
				t.Fatal("Rows is not a prefix of Raw")
			}
		}
		_ = c.Gaps()
	})
}

// A limit of zero or less must not mean "no limit".
func TestReadCollection_RejectsLimitsThatAreNotPositive(t *testing.T) {
	z := buildZip(t, sampleEntries())
	for name, edit := range map[string]func(*CollectionLimits){
		"entries": func(l *CollectionLimits) { l.MaxEntries = 0 },
		"bytes":   func(l *CollectionLimits) { l.MaxFileBytes = -1 },
		"ratio":   func(l *CollectionLimits) { l.MaxRatio = 0 },
		"total":   func(l *CollectionLimits) { l.MaxTotalBytes = 0 },
	} {
		lim := DefaultCollectionLimits
		edit(&lim)
		if _, err := read(t, z, lim); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// FuzzCollectionContents builds a valid zip around fuzzed contents, so the
// fuzzer reaches the name, metadata, log and row checks instead of stopping
// at the zip format.
func FuzzCollectionContents(f *testing.F) {
	f.Add("uploads/auto/x", sampleClientInfo, sampleContext, sampleLog, sampleRows)
	f.Fuzz(func(t *testing.T, name, info, ctx, log, rows string) {
		es := sampleEntries()
		es[eUpload].name = name
		es[eClientInfo].body = info
		es[eContext].body = ctx
		es[eLog].body = log
		es[eRows].body = rows
		var buf bytes.Buffer
		w := zip.NewWriter(&buf)
		for _, e := range es {
			fw, err := w.CreateHeader(&zip.FileHeader{Name: e.name, Method: zip.Deflate})
			if err != nil {
				return // the writer refuses some names; nothing to test
			}
			if _, err := io.WriteString(fw, e.body); err != nil {
				return // a directory name takes no data
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		c, err := read(t, buf.Bytes(), DefaultCollectionLimits)
		if err != nil {
			return
		}
		a, ok := c.Results[yaraArtifact]
		if ok && (!bytes.HasPrefix(a.Raw, a.Rows) || a.Ended != bytes.HasSuffix(a.Raw, []byte(EndRow))) {
			t.Fatal("Rows or Ended disagrees with Raw")
		}
		if strings.Contains(name, "..") && slices.Contains(strings.Split(name, "/"), "..") {
			t.Fatal("accepted a name with a parent element")
		}
		_ = c.Gaps()
	})
}

// patchCompressedSize sets the central directory's compressed size of one
// entry, as an attacker can: archive/zip writes honest headers.
func patchCompressedSize(t *testing.T, z []byte, name string, size uint32) []byte {
	t.Helper()
	out := bytes.Clone(z)
	for i := bytes.Index(out, []byte("PK\x01\x02")); i >= 0 && i+46 <= len(out); {
		nameLen := int(binary.LittleEndian.Uint16(out[i+28:]))
		if string(out[i+46:i+46+nameLen]) == name {
			binary.LittleEndian.PutUint32(out[i+20:], size)
			return out
		}
		next := bytes.Index(out[i+4:], []byte("PK\x01\x02"))
		if next < 0 {
			break
		}
		i += 4 + next
	}
	t.Fatalf("entry not found in central directory")
	return nil
}

// The byte limit on a results file, apart from the metadata limit.
func TestReadCollection_ResultsFileLimit(t *testing.T) {
	es := sampleEntries()
	es[eRows].body = strings.Repeat(strings.SplitAfter(sampleHitRows, "\n")[0], 50) + sentinelLine
	lim := DefaultCollectionLimits
	lim.MaxFileBytes = int64(len(es[eRows].body)) - 1 // above every metadata file
	if lim.MaxFileBytes <= int64(len(sampleContext)) {
		t.Fatal("fixture: results file not larger than the metadata")
	}
	if _, err := read(t, buildZip(t, es), lim); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	lim.MaxFileBytes++
	if _, err := read(t, buildZip(t, es), lim); err != nil {
		t.Fatalf("control at the limit: %v", err)
	}
}

// The total budget stops many entries that each stay under the file limit.
func TestReadCollection_TotalBudget(t *testing.T) {
	z := buildZip(t, sampleEntries())
	lim := DefaultCollectionLimits
	lim.MaxTotalBytes = int64(len(sampleContext) + len(sampleClientInfo))
	if _, err := read(t, z, lim); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	lim.MaxTotalBytes = 1 << 20
	if _, err := read(t, z, lim); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// create_time is when the collection ran, in nanoseconds. Findings take it
// as the time they were observed, so a missing or absurd value is refused.
func TestReadCollection_CreateTime(t *testing.T) {
	withTime := func(v string) []zentry {
		es := sampleEntries()
		es[eContext].body = strings.Replace(sampleContext, `"create_time":1797074254897412226`, v, 1)
		if es[eContext].body == sampleContext {
			t.Fatal("control: the edit did not apply")
		}
		return es
	}
	for name, v := range map[string]string{
		"missing":   `"create_time_x":1`,
		"zero":      `"create_time":0`,
		"negative":  `"create_time":-1`,
		"from 2201": `"create_time":7289654400000000000`,
		"fraction":  `"create_time":1.5e18`,
		"string":    `"create_time":"1797074254897412226"`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := read(t, buildZip(t, withTime(v)), DefaultCollectionLimits)
			if !errors.Is(err, ErrBadCollection) {
				t.Fatalf("err = %v, want ErrBadCollection", err)
			}
		})
	}
	// Control: the last nanosecond before 2201 is accepted.
	if _, err := read(t, buildZip(t, withTime(`"create_time":7289654399999999999`)), DefaultCollectionLimits); err != nil {
		t.Fatalf("control: %v", err)
	}
}
