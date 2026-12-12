// Package report builds the findings report of one read-only assessment, as
// JSON for tools and Markdown for people.
//
// Every string that came from the collection is hostile: the endpoint that
// wrote it may be the attacker's. The JSON keeps such strings byte-exact but
// writes them in ASCII escapes. The Markdown shows each one as a quoted Go
// string inside a code span, so no name can add a heading, close a span or
// reverse the text around it.
package report

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/oit-cyber/fiach/internal/asset"
	"github.com/oit-cyber/fiach/internal/detect"
	"github.com/oit-cyber/fiach/internal/ingest/velociraptor"
)

// Format names the JSON report version.
const Format = "fiach.assess.v1"

// Result lines when there are no findings. With findings, the result counts
// them instead.
const (
	ResultNoHitsComplete   = "No YARA hits in a complete collection. This rules out only the user-mode malware that this rule set detects."
	ResultNoHitsIncomplete = "No YARA hits, but the collection is incomplete. This is not a clean result."
)

// ResultIncompleteNote follows the finding count when the collection is
// incomplete: the findings listed are not all there can be.
const ResultIncompleteNote = "The collection is incomplete, so other hits can be missing."

// Actions states what assess did to the host.
const Actions = "None. fiach assess is read-only."

// Gaps that the report adds to the collection's own.
const (
	GapRejectedRows   = "rows broke the artifact contract and were rejected: a rejected row can hide a hit"
	GapRuleSetUnknown = "the request holds no YARA rule set, so the findings cannot name the rules that produced them"
	GapNoResults      = "the collection holds no results file for the Fiach artifact"
)

// CoverageUserMode is the first coverage statement in every report.
const CoverageUserMode = "A clean live result rules out user-mode malware only; kernel, hypervisor and firmware compromise need the network, boot and offline checks listed."

// coverage lists the checks that CoverageUserMode refers to.
var coverage = []string{
	CoverageUserMode,
	"Network: compare the host's traffic in Zeek or Suricata records with what the host reports.",
	"Boot: check the Secure Boot state, the TPM measured boot log and the firmware hashes (for example with CHIPSEC).",
	"Hypervisor: inspect an ESXi host from the hypervisor itself (VIBs and acceptance levels), not from a guest.",
	"Offline: analyse a memory image away from the host, with tools that the host cannot reach.",
}

// Input is everything one assessment found. Build copies what it keeps.
type Input struct {
	GeneratedAt     time.Time
	ToolVersion     string
	ZipSHA256       string
	ZipBytes        int64
	CollectorSHA256 string
	SessionID       string
	// Observed is what the zip says about its host.
	Observed velociraptor.HostInfo
	// Host is the result of asset.VerifyCollection.
	Host asset.Asset
	// Gaps are the collection's own, from velociraptor.Collection.Gaps.
	Gaps    []string
	Results map[string]velociraptor.Artifact
	// RuleSet is the YARA rules text from the collection's request. Empty
	// means the request held none.
	RuleSet string
	// NotAnalysed names results files in the zip that assess did not read.
	NotAnalysed []string
	Findings    []detect.Finding
	Rejected    []RejectedRow
}

// RejectedRow is one results row that the parser refused. Reason is the
// parser's error text, which never holds input bytes.
type RejectedRow struct {
	Artifact string `json:"artifact"`
	Line     int64  `json:"line"`
	Offset   int64  `json:"offset"`
	Reason   string `json:"reason"`
}

// Report is the findings report. Its JSON form is the Format contract.
type Report struct {
	Format      string     `json:"format"`
	GeneratedAt time.Time  `json:"generated_at"`
	ToolVersion string     `json:"tool_version"`
	Result      string     `json:"result"`
	Actions     string     `json:"actions"`
	Host        Host       `json:"host"`
	Collection  Collection `json:"collection"`
	Findings    []Finding  `json:"findings"`
	// Rejected is named for people: these rows are evidence too.
	Rejected []RejectedRow `json:"rejected_rows"`
	Coverage []string      `json:"coverage"`
}

// Host is the identity of the collection's host.
type Host struct {
	HostKey string `json:"host_key"`
	// Verified is true only when the zip's hostname, FQDN and HostID all
	// matched the inventory row of AssetID.
	Verified   bool     `json:"verified"`
	AssetID    string   `json:"asset_id,omitempty"`
	ClaimedID  string   `json:"claimed_asset_id,omitempty"`
	Class      string   `json:"class"`
	Critical   bool     `json:"critical"`
	InScope    bool     `json:"in_scope"`
	Mismatches []string `json:"mismatches,omitempty"`
	Observed   Observed `json:"observed"`
}

// Observed is what the zip says about its host. The endpoint wrote it.
type Observed struct {
	Hostname string `json:"hostname"`
	Fqdn     string `json:"fqdn"`
	HostID   string `json:"host_id"`
	OS       string `json:"os"`
	IsAdmin  bool   `json:"is_admin"`
}

// Collection describes the input and how complete it is.
type Collection struct {
	ZipSHA256       string `json:"zip_sha256"`
	ZipBytes        int64  `json:"zip_bytes"`
	CollectorSHA256 string `json:"collector_sha256"`
	SessionID       string `json:"session_id"`
	// RuleSetSHA256 is the SHA-256 of the YARA rules text in the request.
	RuleSetSHA256 string       `json:"rule_set_sha256"`
	Complete      bool         `json:"complete"`
	Gaps          []string     `json:"gaps"`
	Results       []ResultFile `json:"results"`
	NotAnalysed   []string     `json:"not_analysed"`
}

// ResultFile is the provenance of one results file in the zip. A Record's
// ResultsSHA256 names the file by its SHA256.
type ResultFile struct {
	Artifact string `json:"artifact"`
	SHA256   string `json:"sha256"`
	Bytes    int64  `json:"bytes"`
	Rows     int64  `json:"rows"`
	Ended    bool   `json:"end_row"`
}

// Finding is one detect.Finding with the hashes a person needs to check it.
type Finding struct {
	ID             string    `json:"id"`
	Target         Target    `json:"target"`
	Rules          []string  `json:"rules"`
	Confidence     int       `json:"confidence"`
	EvidenceSHA256 string    `json:"evidence_sha256"`
	RuleSetSHA256  string    `json:"rule_set_sha256"`
	ObservedAt     time.Time `json:"observed_at"`
	Records        []Record  `json:"records"`
}

// Target is what a finding points at.
type Target struct {
	Kind         string    `json:"kind"`
	PID          int64     `json:"pid,omitzero"`
	ProcessStart time.Time `json:"process_start,omitzero"`
	FilePath     string    `json:"file_path,omitempty"`
	FileSHA256   string    `json:"file_sha256,omitempty"`
}

// Record locates the raw row behind a finding: Length bytes at Offset in
// the results file whose SHA-256 is ResultsSHA256.
type Record struct {
	ResultsSHA256   string `json:"results_sha256"`
	CollectorSHA256 string `json:"collector_sha256"`
	Offset          int64  `json:"offset"`
	Length          int64  `json:"length"`
	SHA256          string `json:"sha256"`
	Line            int64  `json:"line"`
}

// Build makes the report. It fails on a finding whose target kind it does
// not know, so a new kind cannot reach a report without a display.
func Build(in Input) (Report, error) {
	r := Report{
		Format:      Format,
		GeneratedAt: in.GeneratedAt.UTC(),
		ToolVersion: in.ToolVersion,
		Actions:     Actions,
		Host:        host(in.Host, in.Observed),
		Collection: Collection{
			ZipSHA256:       in.ZipSHA256,
			ZipBytes:        in.ZipBytes,
			CollectorSHA256: in.CollectorSHA256,
			SessionID:       in.SessionID,
			Results:         results(in.Results),
			NotAnalysed:     slices.Clone(in.NotAnalysed),
		},
		Rejected: slices.Clone(in.Rejected),
		Coverage: slices.Clone(coverage),
	}
	if in.RuleSet != "" {
		r.Collection.RuleSetSHA256 = hexSHA256([]byte(in.RuleSet))
	}
	r.Collection.Gaps = gaps(in, r.Collection.Results)
	r.Collection.Complete = len(r.Collection.Gaps) == 0
	if r.Collection.NotAnalysed == nil {
		r.Collection.NotAnalysed = []string{}
	}
	if r.Rejected == nil {
		r.Rejected = []RejectedRow{}
	}

	r.Findings = make([]Finding, 0, len(in.Findings))
	for _, f := range in.Findings {
		rf, err := toFinding(f, r.Collection.RuleSetSHA256)
		if err != nil {
			return Report{}, err
		}
		r.Findings = append(r.Findings, rf)
	}
	// Highest confidence first; the ID breaks ties so the order is stable.
	slices.SortStableFunc(r.Findings, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(b.Confidence, a.Confidence), strings.Compare(a.ID, b.ID))
	})

	switch {
	case len(r.Findings) == 1:
		r.Result = "1 finding. Fiach took no action."
	case len(r.Findings) > 1:
		r.Result = fmt.Sprintf("%d findings. Fiach took no action.", len(r.Findings))
	case r.Collection.Complete:
		r.Result = ResultNoHitsComplete
	default:
		r.Result = ResultNoHitsIncomplete
	}
	if len(r.Findings) > 0 && !r.Collection.Complete {
		r.Result += " " + ResultIncompleteNote
	}
	return r, nil
}

// gaps joins the caller's gaps with the ones Build checks itself, each once.
// Build does not rely on the caller for what it can see: the results files
// and their end rows, the rule set and the rejected rows.
func gaps(in Input, files []ResultFile) []string {
	out := slices.Clone(in.Gaps)
	add := func(g string) {
		if !slices.Contains(out, g) {
			out = append(out, g)
		}
	}
	if len(files) == 0 {
		add(GapNoResults)
	}
	for _, f := range files {
		if !f.Ended {
			add(velociraptor.GapNoEndRow)
		}
	}
	if in.RuleSet == "" {
		add(GapRuleSetUnknown)
	}
	if len(in.Rejected) > 0 {
		add(GapRejectedRows)
	}
	if out == nil {
		out = []string{}
	}
	return out
}

// host shows the asset only when VerifyCollection matched it. Any other
// asset, known or not, shows as OT and out of scope with no asset ID, so the
// report never states more about a host than its identity check proved.
func host(a asset.Asset, seen velociraptor.HostInfo) Host {
	h := Host{
		HostKey:    a.HostKey,
		Verified:   a.Verified && a.Known && !a.Unverified,
		ClaimedID:  a.ClaimedID,
		Class:      "OT",
		Mismatches: slices.Clone(a.Mismatches),
		Observed:   Observed{Hostname: seen.Hostname, Fqdn: seen.Fqdn, HostID: seen.HostID, OS: seen.OS, IsAdmin: seen.IsAdmin},
	}
	if !h.Verified {
		return h
	}
	h.AssetID = a.ID
	h.Critical = a.Critical
	h.InScope = a.InScope
	// Only a positive IT tag gives IT; anything else stays OT.
	if a.Class == asset.ClassIT {
		h.Class = "IT"
	}
	return h
}

func results(m map[string]velociraptor.Artifact) []ResultFile {
	out := make([]ResultFile, 0, len(m))
	for _, name := range slices.Sorted(maps.Keys(m)) {
		a := m[name]
		out = append(out, ResultFile{
			Artifact: name,
			SHA256:   hexSHA256(a.Raw),
			Bytes:    int64(len(a.Raw)),
			Rows:     int64(bytes.Count(a.Rows, []byte("\n"))),
			Ended:    a.Ended,
		})
	}
	return out
}

func toFinding(f detect.Finding, ruleSet string) (Finding, error) {
	out := Finding{
		ID:             f.ID,
		Rules:          slices.Clone(f.Rules),
		Confidence:     f.Confidence,
		EvidenceSHA256: f.EvidenceHash,
		RuleSetSHA256:  ruleSet,
		ObservedAt:     f.ObservedAt.UTC(),
		Records:        make([]Record, 0, len(f.Refs)),
	}
	switch f.Target.Kind {
	case detect.TargetProcess:
		out.Target = Target{Kind: "process", PID: f.Target.PID, ProcessStart: f.Target.ProcessStart.UTC()}
	case detect.TargetFile:
		out.Target = Target{Kind: "file", FilePath: f.Target.FilePath, FileSHA256: f.Target.FileSHA256}
	default:
		return Finding{}, fmt.Errorf("report: finding %s has an unknown target kind %d", f.ID, f.Target.Kind)
	}
	for _, ref := range f.Refs {
		out.Records = append(out.Records, Record{
			ResultsSHA256:   ref.InputSHA256,
			CollectorSHA256: ref.CollectorSHA256,
			Offset:          ref.Offset,
			Length:          ref.Length,
			SHA256:          ref.RecordSHA256,
			Line:            ref.Line,
		})
	}
	return out, nil
}

// JSON returns the report as indented JSON in ASCII, with a final newline.
// The same report always gives the same bytes.
func (r Report) JSON() ([]byte, error) {
	b, err := json.Marshal(r, json.Deterministic(true), jsontext.WithIndent("  "))
	if err != nil {
		return nil, fmt.Errorf("report: encode JSON: %w", err)
	}
	return append(asciiJSON(b), '\n'), nil
}

// asciiJSON writes every non-ASCII rune of valid JSON as a \u escape (a
// surrogate pair above U+FFFF). Outside strings, valid JSON is ASCII, so
// only string contents change, and a decoder reads back the same text. A
// terminal that shows the file then cannot act on a right-to-left override.
func asciiJSON(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for len(b) > 0 {
		if b[0] < utf8.RuneSelf {
			out = append(out, b[0])
			b = b[1:]
			continue
		}
		r, size := utf8.DecodeRune(b)
		b = b[size:]
		switch {
		case r > 0xFFFF:
			hi, lo := utf16.EncodeRune(r)
			out = fmt.Appendf(out, `\u%04x\u%04x`, hi, lo)
		default:
			out = fmt.Appendf(out, `\u%04x`, r)
		}
	}
	return out
}

func hexSHA256(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// text shows a string that should be fixed text from Fiach, such as a gap.
// If it holds anything but printable ASCII or holds a backtick, it is shown
// as code instead, so a caller's mistake cannot inject Markdown.
func text(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e || s[i] == '`' {
			return code(s)
		}
	}
	return s
}

// code shows a hostile string as a Markdown code span: a quoted Go string in
// ASCII, so control characters, newlines and bidirectional marks appear as
// escapes. A backtick would close the span, so it becomes \x60, which is
// the same byte in Go syntax.
func code(s string) string {
	return "`" + strings.ReplaceAll(strconv.QuoteToASCII(s), "`", `\x60`) + "`"
}
