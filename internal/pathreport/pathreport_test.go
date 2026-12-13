package pathreport

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/oit-cyber/fiach/internal/cve"
	"github.com/oit-cyber/fiach/internal/evidence"
	"github.com/oit-cyber/fiach/internal/graph"
)

var now = time.Date(2026, 12, 13, 1, 2, 3, 0, time.UTC)

// rlo is a right-to-left override. An attacker puts it in a name so that a
// display reorders the text around it.
const rlo = "\u202e"

const (
	keyWS, keyJump, keyPLC, keyPeer = "k-ws", "k-jump", "k-plc", "k-peer"
	checkedDate                     = "2026-12-12T00:00:00Z"
)

func ref(n int64) evidence.Ref {
	return evidence.Ref{
		InputSHA256: strings.Repeat("a", 64), CollectorSHA256: strings.Repeat("b", 64),
		Offset: n, Length: 40, RecordSHA256: strings.Repeat("c", 64), Line: n + 1,
		SourceIDs: []string{"source" + rlo},
	}
}

func hosts() map[string]graph.HostRef {
	return map[string]graph.HostRef{
		keyWS:   {AssetID: "WS-ENG-1", Addrs: []string{"192.0.2.10"}, Class: "IT", Zones: []string{"it-lan"}, Verified: true},
		keyJump: {AssetID: "JUMP-1", Addrs: []string{"203.0.113.5"}, Class: "IT", Zones: []string{"dmz"}, Verified: true},
		keyPLC:  {AssetID: "PLC-1", Addrs: []string{"198.51.100.20"}, Class: "OT", Zones: []string{"ot-cell"}, Verified: true},
		keyPeer: {AssetID: "", Addrs: []string{"2001:db8::99"}, Class: "OT", Zones: []string{"unknown"}},
	}
}

func hop(from, to string) graph.Hop {
	return graph.Hop{From: from, To: to, Edge: graph.EdgeFlowsTo, Detail: []string{"tcp/502"}, Refs: []evidence.Ref{ref(1)}}
}

func samplePath() graph.Path {
	return graph.Path{
		Source: keyWS, Target: keyPLC,
		Hops:          []graph.Hop{hop(keyWS, keyJump), hop(keyJump, keyPLC)},
		ZoneCrossings: []string{"it-lan -> dmz", "dmz -> ot-cell"},
	}
}

func coverage() []graph.HostCoverage {
	return []graph.HostCoverage{
		{HostKey: keyWS, AssetID: "WS-ENG-1", Collected: true, Verified: true, Complete: true, Connections: true, Logons: true, Software: true, Gaps: []string{}},
		{HostKey: keyJump, AssetID: "JUMP-1", Collected: true, Verified: false, Gaps: []string{"the collection is missing"}},
	}
}

func reachResult() graph.Result {
	return graph.Result{
		Query: "reach-ot", Paths: []graph.Path{samplePath()}, Coverage: coverage(), Hosts: hosts(),
		Limits: graph.Limits{Hops: 6, Max: 1000},
	}
}

func vulnResult() graph.Result {
	r := reachResult()
	r.Query = "vulnerable-stepping-stone"
	r.Vulns = []graph.VulnPath{{
		Path: samplePath(), Host: keyJump, CVE: "CVE-2099-0001", Status: "affected",
		Remedy: cve.Remedy{Patch: []string{"Update Example Controls firmware"}, FixedIn: []string{"2.2.0"}, Controls: []string{"Segment the zone"}, OTFirst: true},
	}}
	r.CVE = cve.End{End: cve.Format, Commit: strings.Repeat("d", 40), Date: checkedDate, Records: 4}
	r.Unchecked = []string{keyPLC}
	return r
}

func md(t *testing.T, r graph.Result) string {
	t.Helper()
	return string(Build(r, now, "test 1").Markdown())
}

func js(t *testing.T, r graph.Result) []byte {
	t.Helper()
	b, err := Build(r, now, "test 1").JSON()
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	return b
}

func TestMarkdown_CoverageIsTheFirstSection(t *testing.T) {
	for _, r := range []graph.Result{reachResult(), vulnResult()} {
		out := md(t, r)
		first := ""
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(line, "## ") {
				first = line
				break
			}
		}
		if first != "## Coverage" {
			t.Errorf("%s: first section is %q, want %q", r.Query, first, "## Coverage")
		}
	}
	// Positive control: the check can fail. Another section exists and comes later.
	out := md(t, reachResult())
	if !strings.Contains(out, "## Paths") || strings.Index(out, "## Paths") < strings.Index(out, "## Coverage") {
		t.Error("control: the Paths section is missing or comes before Coverage")
	}
	// The collected host with no connections and a failed identity check says so.
	if !strings.Contains(out, "no connection rows") || !strings.Contains(out, "NOT VERIFIED") {
		t.Errorf("coverage does not say that a host gave no connections or is not verified:\n%s", out)
	}
}

func TestPathReport_NoPathStatesCoverage(t *testing.T) {
	r := reachResult()
	r.Paths = nil
	r.Limits = graph.Limits{Hops: 4, Max: 1000}
	out := md(t, r)
	want := "No path in the collected connections and logons, within 4 hops."
	if !strings.Contains(out, want) {
		t.Errorf("no sentence %q in:\n%s", want, out)
	}
	if !strings.Contains(out, "`\"JUMP-1\"`") || !strings.Contains(out, "`\"WS-ENG-1\"`") {
		t.Errorf("the per-host coverage is missing:\n%s", out)
	}
	// Positive control: with a path the sentence is absent.
	if strings.Contains(md(t, reachResult()), want) {
		t.Error("control: a result with a path says there is no path")
	}
}

func TestPathReport_EscapesHostileNames(t *testing.T) {
	r := vulnResult()
	h := r.Hosts
	h[keyPeer] = graph.HostRef{AssetID: "CLAIM" + rlo + "ED", Addrs: []string{"2001:db8::99"}, Class: "OT", Zones: []string{"zone" + rlo}}
	h[keyJump] = graph.HostRef{AssetID: "JUMP" + rlo + "-1", Addrs: []string{"203.0.113.5"}, Class: "IT", Zones: []string{"dmz`\n# Heading"}, Verified: true}
	r.Paths[0].ZoneCrossings = []string{"it-lan -> zone" + rlo}
	r.UnknownPeers = []graph.Path{{Source: keyWS, Target: keyPeer, Hops: []graph.Hop{hop(keyWS, keyPeer)}}}
	r.Bridges = []graph.Bridge{{Account: "k-acct", Name: "al" + rlo + "ice", Domain: "CORP", ITHosts: []string{keyWS}, OTHosts: []string{keyPLC}, ITRefs: []evidence.Ref{ref(2)}, OTRefs: []evidence.Ref{ref(3)}}}
	r.Flows = []graph.UndeclaredFlow{{From: keyWS, To: keyPLC, FromZone: "it-lan", ToZone: "ot" + rlo, Service: "tcp/502" + rlo, Refs: []evidence.Ref{ref(4)}}}
	r.Paths[0].Hops[0].Detail = []string{"alice" + rlo + " type 10"}
	r.Vulns[0].Remedy.Patch = []string{"patch" + rlo}

	// Positive control: the raw bytes are in the input, so a missing byte in
	// the output is the work of the escape and not of the test data.
	raw := 0
	for _, s := range []string{h[keyPeer].AssetID, h[keyJump].AssetID, r.Paths[0].ZoneCrossings[0], r.Bridges[0].Name, r.Flows[0].Service, r.Paths[0].Hops[0].Detail[0]} {
		if strings.Contains(s, rlo) {
			raw++
		}
	}
	if raw != 6 {
		t.Fatalf("control: %d of 6 inputs hold the override", raw)
	}

	out := md(t, r)
	if strings.Contains(out, rlo) {
		t.Errorf("the Markdown holds a raw right-to-left override:\n%s", out)
	}
	if !strings.Contains(out, `\u202e`) {
		t.Error("the Markdown does not show the escaped override")
	}
	if strings.Contains(out, "\n# Heading") {
		t.Error("a name injected a heading")
	}
	j := js(t, r)
	if bytes.Contains(j, []byte(rlo)) || !bytes.Contains(j, []byte(`\u202e`)) {
		t.Errorf("the JSON holds a raw override or none escaped:\n%s", j)
	}
	// The JSON still decodes to the exact bytes.
	var back Report
	if err := json.Unmarshal(j, &back); err != nil {
		t.Fatal(err)
	}
	if got := back.Hosts[keyJump].AssetID; got != h[keyJump].AssetID {
		t.Errorf("JSON host asset ID = %q, want %q", got, h[keyJump].AssetID)
	}
	if !utf8.Valid(j) {
		t.Error("the JSON is not valid UTF-8")
	}
	for i, c := range j {
		if c >= utf8.RuneSelf {
			t.Fatalf("JSON byte %d is not ASCII", i)
		}
	}
}

func TestPathReport_NeverSaysNotVulnerable(t *testing.T) {
	banned := func(s string) bool {
		l := strings.ToLower(s)
		return strings.Contains(l, "not vulnerable") || strings.Contains(l, "no vulnerabilit") || strings.Contains(l, "is safe")
	}
	// Positive control: the check finds the phrase.
	if !banned("this host is Not Vulnerable") {
		t.Fatal("control: the check misses the phrase")
	}
	empty := vulnResult()
	empty.Vulns = nil
	noCVE := empty
	noCVE.CVE = cve.End{}
	noCVE.Unchecked = nil
	for name, r := range map[string]graph.Result{"with vulns": vulnResult(), "none found": empty, "no CVE pass": noCVE, "reach": reachResult()} {
		if out := md(t, r); banned(out) {
			t.Errorf("%s: the Markdown says the host is not vulnerable:\n%s", name, out)
		}
		if out := string(js(t, r)); banned(out) {
			t.Errorf("%s: the JSON says the host is not vulnerable", name)
		}
	}
}

func TestPathReport_VulnLinesEndWithTheCVEDate(t *testing.T) {
	out := md(t, vulnResult())
	var lines []string
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "CVE-2099-0001") {
			lines = append(lines, l)
		}
	}
	if len(lines) == 0 {
		t.Fatalf("no vulnerability line:\n%s", out)
	}
	for _, l := range lines {
		if !strings.HasSuffix(l, "CVE data as of "+checkedDate) {
			t.Errorf("vulnerability line %q does not end with the CVE date", l)
		}
	}
	var rep Report
	if err := json.Unmarshal(js(t, vulnResult()), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Format != "fiach.paths.v1" || rep.CVEDataAsOf != checkedDate || !rep.CVELoaded {
		t.Errorf("format %q, cve_data_as_of %q, loaded %v", rep.Format, rep.CVEDataAsOf, rep.CVELoaded)
	}
}

func TestPathReport_NoCVEPassSaysSoftwareWasNotChecked(t *testing.T) {
	r := reachResult()
	out := md(t, r)
	if !strings.Contains(out, "The CVE data was not loaded: the software was not checked.") {
		t.Errorf("the report does not say that the CVE data was not loaded:\n%s", out)
	}
	if strings.Contains(md(t, vulnResult()), "was not loaded") {
		t.Error("control: a load with CVE data says that it was not loaded")
	}
	var rep Report
	if err := json.Unmarshal(js(t, r), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.CVELoaded || rep.CVEDataAsOf != "" {
		t.Errorf("JSON claims CVE data: loaded %v, as of %q", rep.CVELoaded, rep.CVEDataAsOf)
	}
}

func TestPathReport_StatesTheRulesAndFlags(t *testing.T) {
	r := vulnResult()
	r.Paths[0].ViaUnknownPeer = true
	r.Vulns[0].Path.ViaUnknownPeer = true
	r.Capped = true
	out := md(t, r)
	for _, want := range []string{
		"The target counts as a stepping stone. The source does not.",
		"via an unknown peer",
		"The list of results is capped at 1000",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the report lacks %q:\n%s", want, out)
		}
	}
	// Capped and PeersCapped are stated apart: each alone says its own line.
	if strings.Contains(out, "The list of unknown peers is capped") {
		t.Error("PeersCapped is false but the report says that the unknown peers are capped")
	}
	r.Capped, r.PeersCapped = false, true
	out = md(t, r)
	if !strings.Contains(out, "The list of unknown peers is capped at 1000") || strings.Contains(out, "The list of results is capped") {
		t.Errorf("PeersCapped alone is not stated on its own:\n%s", out)
	}
	// Positive control: a path that does not go through an unknown peer has no flag.
	r.Paths[0].ViaUnknownPeer, r.Vulns[0].Path.ViaUnknownPeer = false, false
	if strings.Contains(md(t, r), "via an unknown peer") {
		t.Error("control: a path with no unknown peer carries the flag")
	}
	var rep Report
	if err := json.Unmarshal(js(t, vulnResult()), &rep); err != nil || len(rep.Notes) == 0 {
		t.Errorf("the JSON has no notes: %v", err)
	}
}

func TestPathReport_NamesAPeerByAddressAndLabelsAClaim(t *testing.T) {
	r := reachResult()
	r.UnknownPeers = []graph.Path{{Source: keyWS, Target: keyPeer, Hops: []graph.Hop{hop(keyWS, keyPeer)}}}
	r.Hosts["k-claim"] = graph.HostRef{AssetID: "PLC-9", Class: "OT", Zones: []string{"unknown"}}
	r.Paths = append(r.Paths, graph.Path{Source: keyWS, Target: "k-claim", Hops: []graph.Hop{hop(keyWS, "k-claim")}})
	out := md(t, r)
	if !strings.Contains(out, "`\"2001:db8::99\"`") {
		t.Errorf("an unknown peer is not named by its address:\n%s", out)
	}
	if !strings.Contains(out, "claimed asset ID `\"PLC-9\"`") {
		t.Errorf("an unverified host is not labelled as a claimed asset ID:\n%s", out)
	}
	// Positive control: a verified host is not labelled as a claim.
	if strings.Contains(out, "claimed asset ID `\"WS-ENG-1\"`") {
		t.Error("control: a verified host is labelled as a claim")
	}
}

func TestPathReport_EveryQueryHasASection(t *testing.T) {
	r := reachResult()
	r.Query = "credential-bridge"
	r.Paths = nil
	r.Bridges = []graph.Bridge{{Account: "k", Name: "alice", Domain: "CORP", ITHosts: []string{keyWS}, OTHosts: []string{keyPLC}, ITRefs: []evidence.Ref{ref(1)}, OTRefs: []evidence.Ref{ref(2)}}}
	out := md(t, r)
	if !strings.Contains(out, "`\"CORP\\\\alice\"`") {
		t.Errorf("the account is not shown:\n%s", out)
	}
	r = reachResult()
	r.Query = "undeclared-conduit"
	r.Paths = nil
	r.Flows = []graph.UndeclaredFlow{{From: keyWS, To: keyPLC, FromZone: "it-lan", ToZone: "ot-cell", Service: "tcp/502", Refs: []evidence.Ref{ref(1)}}}
	out = md(t, r)
	if !strings.Contains(out, "`\"tcp/502\"`") || !strings.Contains(out, "`\"ot-cell\"`") {
		t.Errorf("the flow is not shown:\n%s", out)
	}
}

func TestPathReport_DeterministicJSON(t *testing.T) {
	a, b := js(t, vulnResult()), js(t, vulnResult())
	if !bytes.Equal(a, b) {
		t.Error("two builds of one result give different JSON")
	}
}

// For any host name, code gives one printable-ASCII code span that unquotes to
// the exact input, and a report with that name has ASCII JSON that decodes to
// the exact input.
func FuzzEscape(f *testing.F) {
	f.Add("plain")
	f.Add("a" + rlo + "b")
	f.Add("``\n# Heading")
	f.Add(`\x60 and \\x60`)
	f.Add("emoji \U0001F600 and  ")
	f.Fuzz(func(t *testing.T, s string) {
		span := code(s)
		inner, okStart := strings.CutPrefix(span, "`")
		inner, okEnd := strings.CutSuffix(inner, "`")
		if !okStart || !okEnd || strings.Contains(inner, "`") {
			t.Fatalf("not one code span: %q", span)
		}
		for i := 0; i < len(span); i++ {
			if span[i] < 0x20 || span[i] > 0x7e {
				t.Fatalf("byte %d of the span is %#x", i, span[i])
			}
		}
		if back, err := strconv.Unquote(inner); err != nil || back != s {
			t.Fatalf("span %q unquotes to %q, %v", span, back, err)
		}
		if !utf8.ValidString(s) {
			return // JSON refuses invalid UTF-8 (errEncode), so the importers must keep such a name out of the store: see graph.CheckCollectionRef
		}
		r := reachResult()
		r.Hosts[keyWS] = graph.HostRef{AssetID: s, Class: "IT", Zones: []string{s}, Verified: true}
		b, err := Build(r, now, "t").JSON()
		if err != nil {
			t.Fatal(err)
		}
		for i, c := range b {
			if c >= utf8.RuneSelf {
				t.Fatalf("JSON byte %d is not ASCII", i)
			}
		}
		var back Report
		if err := json.Unmarshal(b, &back); err != nil || back.Hosts[keyWS].AssetID != s {
			t.Fatalf("JSON does not decode to the input: %v", err)
		}
	})
}

// A line of CNA text is labelled as the CNA's, so that a reader does not take
// it for Fiach's advice. Fiach's own lines carry their own labels.
func TestMarkdown_LabelsTheCNAText(t *testing.T) {
	r := vulnResult()
	r.Vulns[0].Remedy.Patch = []string{cve.PatchNoteOT, "Update Example Controls firmware"}
	r.Vulns[0].Remedy.Workarounds = []string{"Disable the web service"}
	out := md(t, r)
	for _, want := range []string{
		"CNA solution: `\"Update Example Controls firmware\"`",
		"CNA workaround: `\"Disable the web service\"`",
		"Patch note: `\"" + cve.PatchNoteOT + "\"`",
		"Compensating control: `\"Segment the zone\"`",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the report lacks %q:\n%s", want, out)
		}
	}
	// Positive control: Fiach's own note is not labelled as the CNA's.
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, cve.PatchNoteOT) && strings.Contains(l, "CNA") {
			t.Errorf("a Fiach note is labelled CNA: %q", l)
		}
	}
}

func TestPathReport_StatesAContradiction(t *testing.T) {
	r := reachResult()
	ws := r.Hosts[keyWS]
	ws.Class, ws.Contradicted, ws.Mismatches = "OT", true, []string{"HostID differs from the inventory"}
	r.Hosts[keyWS] = ws
	r.Coverage[0].Contradicted, r.Coverage[0].Mismatches = true, []string{"HostID differs from the inventory"}
	out := md(t, r)
	want := "CONTRADICTED: a collection that claims this asset failed the identity check (`\"HostID differs from the inventory\"`). The host counts as OT."
	if !strings.Contains(out, want) {
		t.Errorf("the coverage line does not state the contradiction %q:\n%s", want, out)
	}
	var rep Report
	if err := json.Unmarshal(js(t, r), &rep); err != nil {
		t.Fatal(err)
	}
	if !rep.Hosts[keyWS].Contradicted || !rep.Coverage[0].Contradicted || len(rep.Coverage[0].Mismatches) != 1 {
		t.Errorf("the JSON does not carry the contradiction: host %+v, coverage %+v", rep.Hosts[keyWS], rep.Coverage[0])
	}
	// Positive control: with no contradiction the line is absent.
	if strings.Contains(md(t, reachResult()), "CONTRADICTED") {
		t.Error("control: a report with no contradiction states one")
	}
}

func TestPathReport_NoPathNamesTheExcludedHosts(t *testing.T) {
	r := reachResult()
	r.Paths = nil
	ws := r.Hosts[keyWS]
	ws.Class, ws.Contradicted, ws.Mismatches = "OT", true, []string{"HostID differs from the inventory"}
	r.Hosts[keyWS] = ws
	r.Hosts["k-claim"] = graph.HostRef{AssetID: "WS-ENG-9", Class: "OT", Zones: []string{"unknown"}}
	out := md(t, r)
	for _, want := range []string{
		"These hosts are not sources of this query, because no collection verifies them as IT:",
		"- asset `\"WS-ENG-1\"`",
		"contradicted: a collection that claims the asset failed the identity check",
		"- claimed asset ID `\"WS-ENG-9\"`",
		"not verified: the inventory does not confirm the collection",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the no-path section lacks %q:\n%s", want, out)
		}
	}
	// Positive control: with no excluded host the list is absent.
	r = reachResult()
	r.Paths = nil
	if strings.Contains(md(t, r), "are not sources of this query") {
		t.Error("control: a result with no excluded host lists one")
	}
}

func TestPathReport_CoverageNamesTheInputs(t *testing.T) {
	r := reachResult()
	r.Inputs = graph.InputHashes{Inventory: strings.Repeat("1", 64), Zones: strings.Repeat("2", 64), Conduits: strings.Repeat("3", 64)}
	out := md(t, r)
	want := "- Inputs of the last load: inventory SHA-256 " + strings.Repeat("1", 64) + ", zone register SHA-256 " + strings.Repeat("2", 64) + ", conduit list SHA-256 " + strings.Repeat("3", 64) + "."
	if !strings.Contains(out, want) || strings.Index(out, want) > strings.Index(out, "## Rules") {
		t.Errorf("the coverage section lacks %q:\n%s", want, out)
	}
	var rep Report
	if err := json.Unmarshal(js(t, r), &rep); err != nil || rep.Inputs.Zones != strings.Repeat("2", 64) {
		t.Errorf("the JSON lacks the inputs: %+v, %v", rep.Inputs, err)
	}
	// Positive control: a result with no recorded input says so.
	if !strings.Contains(md(t, reachResult()), "- Inputs of the last load: not recorded.") {
		t.Error("control: a result with no inputs does not say so")
	}
}

func TestPathReport_NotesAVersion2Inventory(t *testing.T) {
	r := reachResult()
	r.InventoryVersion = 2
	out := md(t, r)
	if !strings.Contains(out, "- inventory version 2: no zones and no OT firmware") {
		t.Errorf("the report has no note for a version 2 inventory:\n%s", out)
	}
	// Positive control: a version 3 inventory has no such note.
	r.InventoryVersion = 3
	if strings.Contains(md(t, r), "inventory version 2") {
		t.Error("control: a version 3 inventory carries the note")
	}
}

func TestPathReport_VulnLineNamesTheSoftware(t *testing.T) {
	r := vulnResult()
	r.Vulns[0].Software = []graph.MatchedSoftware{{Source: "inventory", Vendor: "Example " + rlo + "Controls", Name: "exampleplc", Version: "2.1.0", Status: "affected", FixedIn: []string{"2.2.0"}}}
	out := md(t, r)
	want := "  - Software: source `\"inventory\"`, vendor `\"Example \\u202eControls\"`, name `\"exampleplc\"`, version `\"2.1.0\"`: affected, fixed in `\"2.2.0\"`"
	if !strings.Contains(out, want) {
		t.Errorf("the vulnerability line lacks %q:\n%s", want, out)
	}
	if strings.Contains(out, rlo) {
		t.Error("the report holds a raw right-to-left override")
	}
	var rep Report
	if err := json.Unmarshal(js(t, r), &rep); err != nil || len(rep.Vulns[0].Software) != 1 || rep.Vulns[0].Software[0].Version != "2.1.0" {
		t.Errorf("the JSON lacks the software: %+v, %v", rep.Vulns, err)
	}
}

// The flows with an end in no known zone have their own section, JSON list
// and cap line. Neither list is dropped.
func TestPathReport_UnknownZoneFlowsHaveTheirOwnList(t *testing.T) {
	r := reachResult()
	r.Query = "undeclared-conduit"
	r.Paths = nil
	r.Flows = []graph.UndeclaredFlow{{From: keyWS, To: keyPLC, FromZone: "it-lan", ToZone: "ot-cell", Service: "tcp/502", Refs: []evidence.Ref{ref(1)}}}
	r.UnknownZoneFlows = []graph.UndeclaredFlow{{From: keyWS, To: keyPeer, FromZone: "it-lan", ToZone: "unknown", Service: "tcp/443", Refs: []evidence.Ref{ref(2)}}}
	r.UnknownZoneFlowsCapped = true
	out := md(t, r)
	for _, want := range []string{
		"## Flows with an end in no known zone",
		"service `\"tcp/443\"`",
		"service `\"tcp/502\"`",
		"- The list of flows with an end in no known zone is capped at",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the report lacks %q:\n%s", want, out)
		}
	}
	var rep Report
	if err := json.Unmarshal(js(t, r), &rep); err != nil || len(rep.UnknownZoneFlows) != 1 || len(rep.Flows) != 1 || !rep.UnknownZoneFlowsCapped {
		t.Errorf("JSON: flows %d, unknown-zone flows %d, capped %v, err %v", len(rep.Flows), len(rep.UnknownZoneFlows), rep.UnknownZoneFlowsCapped, err)
	}
	// Control: with no unknown-zone flow the section says so.
	r.UnknownZoneFlows, r.UnknownZoneFlowsCapped = nil, false
	if out := md(t, r); !strings.Contains(out, "No undeclared flow has an end in no known zone.") || strings.Contains(out, "tcp/443") {
		t.Errorf("control: the empty section is wrong:\n%s", out)
	}
}

// coverageSection returns the Markdown between the Coverage heading and the
// next section.
func coverageSection(t *testing.T, r graph.Result) string {
	t.Helper()
	out := md(t, r)
	start := strings.Index(out, "## Coverage")
	end := strings.Index(out, "## Rules")
	if start < 0 || end < start {
		t.Fatalf("no coverage section:\n%s", out)
	}
	return out[start:end]
}

// The coverage section lists the inventory and the collected hosts. The
// peers that the query touched are a count per zone. The JSON keeps every
// peer.
func TestPathReport_CoverageCountsPeersByZone(t *testing.T) {
	r := reachResult()
	for i := 1; i <= 3; i++ {
		key := fmt.Sprintf("k-peer-%d", i)
		r.Hosts[key] = graph.HostRef{Addrs: []string{fmt.Sprintf("2001:db8::%d", i)}, Class: "OT", Zones: []string{"unknown"}}
		r.Coverage = append(r.Coverage, graph.HostCoverage{HostKey: key, Gaps: []string{"no complete collection"}})
	}
	r.Coverage = append(r.Coverage, graph.HostCoverage{HostKey: keyPeer, Gaps: []string{"no complete collection"}})
	r.Hosts["k-cell-peer"] = graph.HostRef{Addrs: []string{"198.51.100.99"}, Class: "OT", Zones: []string{"ot-cell"}}
	r.Coverage = append(r.Coverage, graph.HostCoverage{HostKey: "k-cell-peer", Gaps: []string{"no complete collection"}})
	cov := coverageSection(t, r)
	for _, want := range []string{"- 4 peers in zone `\"unknown\"`", "- 1 peer in zone `\"ot-cell\"`", "asset `\"WS-ENG-1\"`", "asset `\"JUMP-1\"`"} {
		if !strings.Contains(cov, want) {
			t.Errorf("coverage lacks %q:\n%s", want, cov)
		}
	}
	for _, peerAddr := range []string{"2001:db8::1", "2001:db8::99", "198.51.100.99"} {
		if strings.Contains(cov, peerAddr) {
			t.Errorf("coverage names the peer %s on its own line:\n%s", peerAddr, cov)
		}
	}
	var rep Report
	if err := json.Unmarshal(js(t, r), &rep); err != nil || len(rep.Coverage) != 7 {
		t.Errorf("JSON coverage has %d entries, want 7 (err %v)", len(rep.Coverage), err)
	}
}

// An inventory host with no collection reads "not collected". NOT VERIFIED
// is for a collection that failed the identity check.
func TestPathReport_UncollectedTargetIsNotCollected(t *testing.T) {
	r := reachResult()
	r.Coverage = append(r.Coverage, graph.HostCoverage{HostKey: keyPLC, AssetID: "PLC-1", Gaps: []string{"no complete collection"}})
	cov := coverageSection(t, r)
	plcLine := ""
	for _, line := range strings.Split(cov, "\n") {
		if strings.Contains(line, "PLC-1") {
			plcLine = line
		}
	}
	if !strings.Contains(plcLine, ": not collected.") || strings.Contains(plcLine, "NOT VERIFIED") {
		t.Errorf("PLC-1 line = %q, want not collected", plcLine)
	}
	// Control: the collected host that failed the identity check is NOT VERIFIED.
	if !strings.Contains(cov, "asset `\"JUMP-1\"` at `\"203.0.113.5\"` (IT, zones `\"dmz\"`): **NOT VERIFIED**") {
		t.Errorf("control: JUMP-1 is not NOT VERIFIED:\n%s", cov)
	}
}

// CVE data that another matcher version wrote says so: the software was not
// checked, and the data must be loaded again with this build.
func TestPathReport_StaleCVEDataSaysLoadAgain(t *testing.T) {
	const want = "must be loaded again with this build"
	r := reachResult()
	r.CVEStale = true
	for name, out := range map[string]string{"coverage": md(t, r), "vulns": md(t, vulnResultStale())} {
		if !strings.Contains(out, want) {
			t.Errorf("%s: the report does not say that the CVE data must be loaded again:\n%s", name, out)
		}
	}
	// Positive control: a current result does not say it.
	if strings.Contains(md(t, vulnResult()), want) || strings.Contains(md(t, reachResult()), want) {
		t.Error("control: a result with current or no CVE data says to load again")
	}
	var rep Report
	if err := json.Unmarshal(js(t, r), &rep); err != nil {
		t.Fatal(err)
	}
	if !rep.CVEStale || rep.CVELoaded {
		t.Errorf("JSON: cve_stale %v, cve_loaded %v, want true and false", rep.CVEStale, rep.CVELoaded)
	}
}

func vulnResultStale() graph.Result {
	r := vulnResult()
	r.CVE = cve.End{}
	r.CVEStale = true
	return r
}

// A host that left the inventory reads as OT. Its coverage line says "left
// the inventory" and never "identity verified".
func TestPathReport_StatesAHostThatLeftTheInventory(t *testing.T) {
	r := reachResult()
	jump := r.Hosts[keyJump]
	jump.Class, jump.Former = "OT", true
	r.Hosts[keyJump] = jump
	r.Coverage[1] = graph.HostCoverage{HostKey: keyJump, AssetID: "JUMP-1", Collected: true, Verified: true, Complete: true, Former: true, Gaps: []string{}}
	out := md(t, r)
	if !strings.Contains(out, "left the inventory") {
		t.Errorf("the coverage line does not say that the host left the inventory:\n%s", out)
	}
	var rep Report
	if err := json.Unmarshal(js(t, r), &rep); err != nil {
		t.Fatal(err)
	}
	if !rep.Hosts[keyJump].Former || !rep.Coverage[1].Former {
		t.Errorf("the JSON does not carry the departure: host %+v, coverage %+v", rep.Hosts[keyJump], rep.Coverage[1])
	}
	// Positive control: a host in the inventory is not marked.
	if strings.Contains(md(t, reachResult()), "left the inventory") {
		t.Error("control: a report with no departed host says one left")
	}
}
