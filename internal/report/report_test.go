package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/oit-cyber/fiach/internal/asset"
	"github.com/oit-cyber/fiach/internal/detect"
	"github.com/oit-cyber/fiach/internal/evidence"
	"github.com/oit-cyber/fiach/internal/ingest/velociraptor"
)

const (
	zipSHA       = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	collectorSHA = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	hostKey      = "collection:" + zipSHA
	artifact     = "Custom.Fiach.YaraHits"
	rules        = "rule Fiach_Benign_Test { strings: $a = \"x\" condition: $a }"
	// hostile holds what an attacker can put in a name: a right-to-left
	// override, a newline that starts a Markdown heading, a backtick that
	// would close a code span (one, so that a missed escape leaves the
	// line's backticks odd), HTML and a table pipe.
	hostile = "C:\\tmp\\inv\u202Eexe.txt\n# injected heading `x <script>|"
)

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func base() Input {
	row := `{"Fqdn":"ws-off-17.corp.example","Rule":"Fiach_Benign_Test"}` + "\n"
	return Input{
		GeneratedAt:     time.Date(2026, 12, 12, 11, 0, 0, 0, time.UTC),
		ToolVersion:     "test",
		ZipSHA256:       zipSHA,
		ZipBytes:        4096,
		CollectorSHA256: collectorSHA,
		SessionID:       "F.D4T3ST",
		Observed:        velociraptor.HostInfo{Hostname: "ws-off-17", Fqdn: "ws-off-17.corp.example", HostID: "9e8d7c6b-5a49-4382-8170-6f5e4d3c2b1a", OS: "windows", IsAdmin: true},
		Host:            asset.Asset{HostKey: hostKey, ID: "WS-OFF-17", FQDN: "ws-off-17.corp.example", Class: asset.ClassIT, InScope: true, Known: true, Verified: true},
		Results:         map[string]velociraptor.Artifact{artifact: {Raw: []byte(row + velociraptor.EndRow), Rows: []byte(row), Ended: true}},
		RuleSet:         rules,
	}
}

func finding(path string, conf int) detect.Finding {
	return detect.Finding{
		ID:      sum(path),
		HostKey: hostKey,
		Target:  detect.Target{Kind: detect.TargetFile, FilePath: path, FileSHA256: sum("file")},
		Rules:   []string{"Fiach_Benign_Test"},
		Sources: []detect.Source{detect.SourceVelociraptorYARA},
		Refs: []evidence.Ref{{
			InputSHA256: sum("entry"), CollectorSHA256: collectorSHA,
			Offset: 0, Length: 10, RecordSHA256: sum("record"), Line: 1,
		}},
		EvidenceHash: sum("evidence" + path),
		Confidence:   conf,
		ObservedAt:   time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC),
	}
}

func build(t *testing.T, in Input) Report {
	t.Helper()
	r, err := Build(in)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return r
}

// The result line must never call an incomplete collection clean.
func TestBuild_ResultFollowsCompleteness(t *testing.T) {
	clean := build(t, base())
	if !clean.Collection.Complete || clean.Result != ResultNoHitsComplete {
		t.Fatalf("complete, no hits: %+v %q", clean.Collection, clean.Result)
	}

	in := base()
	in.Gaps = []string{velociraptor.GapNoEndRow}
	r := build(t, in)
	if r.Collection.Complete || r.Result != ResultNoHitsIncomplete {
		t.Fatalf("gap, no hits: complete=%v result=%q", r.Collection.Complete, r.Result)
	}

	in = base()
	in.Findings = []detect.Finding{finding("/tmp/a", 50)}
	in.Gaps = []string{velociraptor.GapNoEndRow}
	r = build(t, in)
	if r.Collection.Complete || !strings.HasPrefix(r.Result, "1 finding.") || !strings.Contains(r.Result, ResultIncompleteNote) {
		t.Fatalf("gap, one finding: result=%q", r.Result)
	}
	// Control: with no gap, the note is absent.
	in.Gaps = nil
	if r = build(t, in); strings.Contains(r.Result, ResultIncompleteNote) {
		t.Fatalf("complete, one finding: result=%q", r.Result)
	}
}

// A rejected row can hide a hit, and a missing rule set leaves the findings
// without their source: both make the collection incomplete.
func TestBuild_ReportLevelGaps(t *testing.T) {
	in := base()
	in.Rejected = []RejectedRow{{Artifact: artifact, Line: 3, Offset: 120, Reason: "velociraptor: invalid row: Rule invalid"}}
	if r := build(t, in); r.Collection.Complete || !slices.Contains(r.Collection.Gaps, GapRejectedRows) {
		t.Fatalf("rejected row: %+v", r.Collection)
	}
	in = base()
	in.RuleSet = ""
	if r := build(t, in); r.Collection.Complete || !slices.Contains(r.Collection.Gaps, GapRuleSetUnknown) || r.Collection.RuleSetSHA256 != "" {
		t.Fatalf("no rule set: %+v", r.Collection)
	}
}

func TestBuild_FindingCarriesItsEvidence(t *testing.T) {
	in := base()
	in.Findings = []detect.Finding{finding("/tmp/low", 10), finding("/tmp/high", 90)}
	r := build(t, in)
	if len(r.Findings) != 2 || r.Findings[0].Confidence != 90 {
		t.Fatalf("findings not ordered by confidence: %+v", r.Findings)
	}
	f := r.Findings[0]
	if f.RuleSetSHA256 != sum(rules) || f.EvidenceSHA256 != sum("evidence/tmp/high") || f.ID != sum("/tmp/high") {
		t.Fatalf("finding = %+v", f)
	}
	if len(f.Records) != 1 || f.Records[0].ResultsSHA256 != sum("entry") || f.Records[0].SHA256 != sum("record") {
		t.Fatalf("records = %+v", f.Records)
	}
	if f.Target.Kind != "file" || f.Target.FilePath != "/tmp/high" {
		t.Fatalf("target = %+v", f.Target)
	}
}

func TestBuild_ResultsProvenance(t *testing.T) {
	in := base()
	r := build(t, in)
	raw := in.Results[artifact].Raw
	want := ResultFile{Artifact: artifact, SHA256: sum(string(raw)), Bytes: int64(len(raw)), Rows: 1, Ended: true}
	if len(r.Collection.Results) != 1 || r.Collection.Results[0] != want {
		t.Fatalf("results = %+v, want %+v", r.Collection.Results, want)
	}
}

// An unverified host shows what the zip reported, so a responder can check
// the machine and enrol it, and it says that Fiach refuses every action.
func TestMarkdown_UnverifiedHost(t *testing.T) {
	in := base()
	// The class and ID must not leak from a record that is not verified,
	// even if a caller fills them.
	in.Host = asset.Asset{HostKey: hostKey, ID: "WS-OFF-17", Class: asset.ClassIT, Critical: true, InScope: true, Unverified: true, ClaimedID: "WS-OFF-17", Mismatches: []string{asset.MismatchNotEnrolled}}
	r := build(t, in)
	if r.Host.Verified || r.Host.Class != "OT" || r.Host.AssetID != "" || r.Host.InScope || r.Host.Critical {
		t.Fatalf("host = %+v", r.Host)
	}
	md := string(r.Markdown())
	for _, want := range []string{"UNVERIFIED", asset.MismatchNotEnrolled, in.Observed.HostID, "refuses every action"} {
		if !strings.Contains(md, want) {
			t.Errorf("Markdown lacks %q", want)
		}
	}
}

func TestMarkdown_AlwaysStatesCoverage(t *testing.T) {
	md := string(build(t, base()).Markdown())
	if !strings.Contains(md, CoverageUserMode) {
		t.Fatal("Markdown lacks the coverage statement")
	}
}

// Every hostile string reaches the Markdown inside a code span, quoted, on
// one line, in ASCII.
func TestMarkdown_EscapesHostileStrings(t *testing.T) {
	in := base()
	in.Findings = []detect.Finding{finding(hostile, 50)}
	in.Findings[0].Rules = []string{hostile}
	in.Observed = velociraptor.HostInfo{Hostname: hostile, Fqdn: hostile, HostID: hostile, OS: hostile}
	in.SessionID = hostile
	in.ToolVersion = hostile
	in.Host = asset.Asset{HostKey: hostKey, Unverified: true, ClaimedID: hostile, Mismatches: []string{hostile}}
	in.Gaps = []string{hostile}
	in.Rejected = []RejectedRow{{Artifact: hostile, Line: 1, Reason: hostile}}
	in.Results = map[string]velociraptor.Artifact{hostile: in.Results[artifact]}
	md := build(t, in).Markdown()

	// Positive control: the input holds the bytes that the checks look for.
	if !strings.Contains(hostile, "\u202E") || !strings.Contains(hostile, "\n# injected") || !strings.Contains(hostile, "`") {
		t.Fatal("control: hostile string lost its markers")
	}
	for i, r := range string(md) {
		if r > utf8.RuneSelf-1 || (r < 0x20 && r != '\n') {
			t.Fatalf("byte %d: rune %U in Markdown", i, r)
		}
	}
	for n, line := range strings.Split(string(md), "\n") {
		if strings.HasPrefix(line, "# injected") {
			t.Fatalf("line %d: hostile string started a heading", n+1)
		}
		if strings.Count(line, "`")%2 != 0 {
			t.Fatalf("line %d: unbalanced code span: %s", n+1, line)
		}
		if strings.Contains(line, "injected") && !strings.Contains(line, "`\"") {
			t.Fatalf("line %d: hostile string outside a quoted code span: %s", n+1, line)
		}
	}
	// Fourteen fields hold the hostile string, and each must appear escaped:
	// file path, rule, hostname, FQDN, HostID, OS, session ID, tool version,
	// claimed ID, mismatch, gap, rejected artifact, rejected reason and
	// results artifact.
	if n := bytes.Count(md, []byte(`\u202e`)); n != 14 {
		t.Fatalf("the escaped override appears %d times, want 14", n)
	}
}

// The JSON keeps every value byte-exact, in ASCII, and the same input gives
// the same bytes.
func TestJSON_ExactASCIIDeterministic(t *testing.T) {
	in := base()
	in.Findings = []detect.Finding{finding(hostile, 50), finding("/tmp/b", 50)}
	for _, name := range []string{"Z.Last", "A.First", "M.Middle"} {
		in.Results[name] = in.Results[artifact]
	}
	a, err := build(t, in).JSON()
	if err != nil {
		t.Fatal(err)
	}
	b, err := build(t, in).JSON()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("two builds of one input differ")
	}
	for i, c := range a {
		if c >= utf8.RuneSelf {
			t.Fatalf("byte %d is not ASCII", i)
		}
	}
	var back Report
	if err := json.Unmarshal(a, &back); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(back.Findings, func(f Finding) bool { return f.Target.FilePath == hostile }) {
		t.Fatal("the hostile path did not survive the round trip byte-exact")
	}
	if back.Format != Format {
		t.Fatalf("format = %q", back.Format)
	}
}

// Only a VerifyCollection match is a verified host. A known asset from
// Lookup has had no identity check.
func TestBuild_VerifiedNeedsTheIdentityCheck(t *testing.T) {
	r := build(t, base())
	if !r.Host.Verified || r.Host.Class != "IT" || r.Host.AssetID != "WS-OFF-17" || !r.Host.InScope {
		t.Fatalf("control: verified host = %+v", r.Host)
	}
	in := base()
	in.Host.Verified = false
	if r = build(t, in); r.Host.Verified || r.Host.Class != "OT" || r.Host.AssetID != "" || r.Host.InScope {
		t.Fatalf("known, not verified: %+v", r.Host)
	}
}

// Build checks the results itself: a missing end row or no results file at
// all is incomplete, whatever gaps the caller passed.
func TestBuild_ChecksResultsItself(t *testing.T) {
	in := base()
	a := in.Results[artifact]
	a.Ended = false
	in.Results = map[string]velociraptor.Artifact{artifact: a}
	if r := build(t, in); r.Collection.Complete || !slices.Contains(r.Collection.Gaps, velociraptor.GapNoEndRow) {
		t.Fatalf("no end row: %+v", r.Collection)
	}
	// The caller's gap and Build's own appear once.
	in.Gaps = []string{velociraptor.GapNoEndRow}
	if r := build(t, in); len(r.Collection.Gaps) != 1 {
		t.Fatalf("gaps = %q", r.Collection.Gaps)
	}
	in = base()
	in.Results = nil
	r := build(t, in)
	if r.Collection.Complete || !slices.Contains(r.Collection.Gaps, GapNoResults) {
		t.Fatalf("no results: %+v", r.Collection)
	}
	if !bytes.Contains(r.Markdown(), []byte("- Results files: none\n")) {
		t.Fatal("Markdown does not say that there are no results files")
	}
}

// Text that should be fixed but is not plain ASCII is shown escaped.
func TestMarkdown_EscapesUnexpectedFixedText(t *testing.T) {
	in := base()
	in.Gaps = []string{hostile}
	md := build(t, in).Markdown()
	if !bytes.Contains(md, []byte(`\n# injected`)) || !bytes.Contains(md, []byte(`\u202e`)) {
		t.Fatal("a gap with hostile bytes was not escaped")
	}
}

// Results files that assess did not read are named, as coverage, without
// making the collection incomplete: the kit collector also runs artifacts
// that this version does not analyse.
func TestBuild_NamesResultsNotAnalysed(t *testing.T) {
	in := base()
	in.NotAnalysed = []string{"Windows.Memory.Acquisition", hostile}
	r := build(t, in)
	if !r.Collection.Complete || !slices.Equal(r.Collection.NotAnalysed, in.NotAnalysed) {
		t.Fatalf("collection = %+v", r.Collection)
	}
	md := r.Markdown()
	if !bytes.Contains(md, []byte("not analysed")) || !bytes.Contains(md, []byte(`"Windows.Memory.Acquisition"`)) || !bytes.Contains(md, []byte(`\u202e`)) {
		t.Fatalf("Markdown does not name the unread results:\n%s", md)
	}
	// Control: with none, the JSON holds an empty list, not null.
	js, err := build(t, base()).JSON()
	if err != nil || !bytes.Contains(js, []byte(`"not_analysed": []`)) {
		t.Fatalf("JSON: %v", err)
	}
}
