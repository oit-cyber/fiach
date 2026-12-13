package assess

import (
	"bytes"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oit-cyber/fiach/internal/asset"
	"github.com/oit-cyber/fiach/internal/evidence"
	"github.com/oit-cyber/fiach/internal/ingest/velociraptor"
	"github.com/oit-cyber/fiach/internal/report"
)

const collectorSHA = "c0ffee0000000000000000000000000000000000000000000000000000000000"

func config(t *testing.T, assetID string) Config {
	t.Helper()
	store, err := evidence.Open(t.TempDir(), 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(fixtureInventory)
	if err != nil {
		t.Fatal(err)
	}
	inv, rej, err := asset.Load(bytes.NewReader(data))
	if err != nil || len(rej) != 0 {
		t.Fatalf("inventory: rej=%+v err=%v", rej, err)
	}
	return Config{
		Store:           store,
		Inventory:       inv,
		AssetID:         assetID,
		CollectorSHA256: collectorSHA,
		Limits:          velociraptor.DefaultCollectionLimits,
		Now:             time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC),
		ToolVersion:     "test",
	}
}

func readFixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(fixtureZip)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func run(t *testing.T, zip []byte, cfg Config) report.Report {
	t.Helper()
	r, err := Run(bytes.NewReader(zip), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return r
}

// golden compares got with a committed file, or rewrites it with -update.
func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := "testdata/" + name
	if *update {
		if err := os.WriteFile(path, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path) //nolint:gosec // G304: a golden file name that the test itself gives.
	if err != nil {
		t.Fatalf("%v (run with -update to create it)", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs from the golden file; run with -update after you check the change\n--- got ---\n%s", name, got)
	}
}

// The whole pipeline on the committed fixture: zip, store, read, verify,
// parse, detect, report.
func TestRun_Golden(t *testing.T) {
	r := run(t, readFixture(t), config(t, "WS-OFF-17"))
	if len(r.Findings) != 2 || !r.Collection.Complete || !r.Host.Verified || r.Host.Class != "IT" {
		t.Fatalf("findings=%d complete=%v host=%+v", len(r.Findings), r.Collection.Complete, r.Host)
	}
	if !r.Findings[0].ObservedAt.Equal(time.Unix(0, createTime)) {
		t.Errorf("observed at %v, want the collection's create_time", r.Findings[0].ObservedAt)
	}
	js, err := r.JSON()
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "report.golden.json", js)
	golden(t, "report.golden.md", r.Markdown())
}

// Every record that a finding names reads back from the evidence store with
// its hash checked: a person can verify each finding from the raw bytes.
func TestRun_EveryRecordReadsBackFromTheStore(t *testing.T) {
	cfg := config(t, "WS-OFF-17")
	r := run(t, readFixture(t), cfg)
	n := 0
	for _, f := range r.Findings {
		for _, rec := range f.Records {
			ref := evidence.Ref{InputSHA256: rec.ResultsSHA256, CollectorSHA256: rec.CollectorSHA256, Offset: rec.Offset, Length: rec.Length, RecordSHA256: rec.SHA256}
			b, err := cfg.Store.Read(ref)
			if err != nil {
				t.Fatalf("finding %s: %v", f.ID, err)
			}
			if !bytes.Contains(b, []byte(`"Rule":"Fiach_Benign_Test"`)) {
				t.Fatalf("record is not a hit row: %q", b)
			}
			n++
		}
	}
	if n != 2 {
		t.Fatalf("%d records read back, want 2", n)
	}
	// The zip itself is in the store under the report's hash.
	f, err := cfg.Store.OpenInput(r.Collection.ZipSHA256)
	if err != nil {
		t.Fatalf("zip not in store: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRun_UnverifiedHostStillReports(t *testing.T) {
	r := run(t, readFixture(t), config(t, "HMI-02"))
	if r.Host.Verified || r.Host.ClaimedID != "HMI-02" || len(r.Findings) != 2 {
		t.Fatalf("host=%+v findings=%d", r.Host, len(r.Findings))
	}
}

// A timeout cuts the end row, and a bad row is rejected: both reach the
// report as gaps, and the good rows still become findings.
func TestRun_IncompleteCollection(t *testing.T) {
	rows := strings.TrimSuffix(hitRows, velociraptor.EndRow) + `{"Fqdn":"x","Rule":"bad rule"}` + "\n"
	r := run(t, collectionZip(t, rows), config(t, "WS-OFF-17"))
	if r.Collection.Complete || len(r.Rejected) != 1 || len(r.Findings) != 2 {
		t.Fatalf("complete=%v rejected=%+v findings=%d", r.Collection.Complete, r.Rejected, len(r.Findings))
	}
	for _, g := range []string{velociraptor.GapNoEndRow, report.GapRejectedRows} {
		if !strings.Contains(strings.Join(r.Collection.Gaps, "\n"), g) {
			t.Errorf("gaps lack %q", g)
		}
	}
}

func TestRun_RefusesBadZip(t *testing.T) {
	_, err := Run(strings.NewReader("PK\x03\x04 not a zip"), config(t, "WS-OFF-17"))
	if !errors.Is(err, velociraptor.ErrBadCollection) {
		t.Fatalf("err = %v, want ErrBadCollection", err)
	}
}

func TestRun_RefusesMissingConfig(t *testing.T) {
	for want, edit := range map[string]func(*Config){
		"no evidence store": func(c *Config) { c.Store = nil },
		"no inventory":      func(c *Config) { c.Inventory = nil },
		"no asset ID":       func(c *Config) { c.AssetID = "" },
		"no report time":    func(c *Config) { c.Now = time.Time{} },
	} {
		t.Run(want, func(t *testing.T) {
			cfg := config(t, "WS-OFF-17")
			edit(&cfg)
			if _, err := Run(bytes.NewReader(readFixture(t)), cfg); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("err = %v, want %q", err, want)
			}
		})
	}
}

// Past MaxRejections the parser stops, so the rows after it were never read.
// The report must say so, not only list the rejected rows.
func TestRun_ParseStoppedIsAGap(t *testing.T) {
	rows := strings.Repeat(`{"bad":1}`+"\n", velociraptor.MaxRejections+1) + hitRows
	r := run(t, collectionZip(t, rows), config(t, "WS-OFF-17"))
	if r.Collection.Complete || len(r.Findings) != 0 || !strings.Contains(strings.Join(r.Collection.Gaps, "\n"), GapParseStopped) {
		t.Fatalf("complete=%v findings=%d gaps=%q", r.Collection.Complete, len(r.Findings), r.Collection.Gaps)
	}
}

// A zip that names a real asset but reports another HostID is not that
// asset: the report shows an unverified host with the HostID mismatch.
func TestRun_WrongHostIDIsUnverified(t *testing.T) {
	zip := collectionZipFor(t, hitRows, "11111111-2222-4333-8444-555555555555")
	r := run(t, zip, config(t, "WS-OFF-17"))
	if r.Host.Verified || r.Host.Class != "OT" || !slices.Contains(r.Host.Mismatches, asset.MismatchHostID) {
		t.Fatalf("host = %+v", r.Host)
	}
}

// A zip with no results file for the artifact gives a report with no
// findings that says the collection is incomplete, never a clean result.
func TestRun_NoResultsFile(t *testing.T) {
	r := run(t, collectionZip(t, ""), config(t, "WS-OFF-17"))
	if r.Collection.Complete || len(r.Findings) != 0 || r.Result != report.ResultNoHitsIncomplete {
		t.Fatalf("complete=%v findings=%d result=%q gaps=%q", r.Collection.Complete, len(r.Findings), r.Result, r.Collection.Gaps)
	}
}

// One offline collection comes from one host. A row that names another
// FQDN was added or merged: it is rejected, so it shows in the report and
// makes the collection incomplete, and it never becomes a finding here.
func TestRun_RowFromAnotherHostIsRejected(t *testing.T) {
	other := strings.Replace(strings.SplitAfter(hitRows, "\n")[0], `"Fqdn":"ws-off-17.corp.example"`, `"Fqdn":"dc-01.corp.example"`, 1)
	if !strings.Contains(other, "dc-01") {
		t.Fatal("control: the edit did not apply")
	}
	r := run(t, collectionZip(t, other+hitRows), config(t, "WS-OFF-17"))
	if r.Collection.Complete || len(r.Rejected) != 1 || r.Rejected[0].Line != 1 || len(r.Findings) != 2 {
		t.Fatalf("complete=%v rejected=%+v findings=%d", r.Collection.Complete, r.Rejected, len(r.Findings))
	}
	if strings.Contains(r.Rejected[0].Reason, "dc-01") {
		t.Fatalf("reason copies the row: %q", r.Rejected[0].Reason)
	}
}

// A rejected row's reason names the rule only: no bytes from the row.
func TestRun_RejectionReasonHoldsNoInput(t *testing.T) {
	const marker = "zzMARKERzz"
	bad := `{"Fqdn":"ws-off-17.corp.example","Rule":"` + marker + `!","TargetKind":"file"}` + "\n"
	r := run(t, collectionZip(t, bad+hitRows), config(t, "WS-OFF-17"))
	if len(r.Rejected) != 1 {
		t.Fatalf("rejected = %+v", r.Rejected)
	}
	if strings.Contains(r.Rejected[0].Reason, marker) || r.Rejected[0].Reason == "" {
		t.Fatalf("reason = %q", r.Rejected[0].Reason)
	}
}

// The zip's other artifacts are named in the report as not analysed.
func TestRun_NamesOtherArtifacts(t *testing.T) {
	zip := collectionZipWith(t, hitRows, fixtureHostID, map[string]string{"results/Windows.Memory.Acquisition.json": "{}\n"})
	r := run(t, zip, config(t, "WS-OFF-17"))
	if !slices.Equal(r.Collection.NotAnalysed, []string{"Windows.Memory.Acquisition"}) {
		t.Fatalf("not analysed = %q", r.Collection.NotAnalysed)
	}
}

func TestAnalyse_MatchesRun(t *testing.T) {
	zip := readFixture(t)
	want := run(t, zip, config(t, "WS-OFF-17"))
	got, err := Analyse(bytes.NewReader(zip), config(t, "WS-OFF-17"))
	if err != nil {
		t.Fatalf("Analyse: %v", err)
	}
	if !reflect.DeepEqual(got.Report, want) {
		t.Errorf("Analyse report differs from Run")
	}
	if len(got.Findings) != len(want.Findings) || len(got.Findings) == 0 {
		t.Errorf("findings = %d, report findings = %d", len(got.Findings), len(want.Findings))
	}
	if !got.Host.Verified || got.Host.ID != "WS-OFF-17" {
		t.Errorf("host = %+v", got.Host)
	}
	if got.ZipSHA256 != want.Collection.ZipSHA256 {
		t.Errorf("zip sha %q, report %q", got.ZipSHA256, want.Collection.ZipSHA256)
	}
}

// Two zips from two collector binaries, each with no YARA hit, hold the same
// results file. The second assess must not fail on it.
func TestRun_TwoCollectorsSameEmptyResults(t *testing.T) {
	cfg := config(t, "WS-OFF-17")
	run(t, collectionZipFor(t, velociraptor.EndRow, fixtureHostID), cfg)
	cfg.CollectorSHA256 = strings.Repeat("d", 64)
	other := collectionZipFor(t, velociraptor.EndRow, "00000000-0000-4000-8000-000000000099")
	if _, err := Run(bytes.NewReader(other), cfg); err != nil {
		t.Fatalf("Run with a second collector: %v", err)
	}
}
