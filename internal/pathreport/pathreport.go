// Package pathreport builds the report of one graph query, as JSON for tools
// and Markdown for people.
//
// Every name in a report came from a collection, an inventory or a CVE record,
// so each one is hostile text. The JSON keeps each string byte-exact and writes
// it in ASCII escapes. The Markdown shows each one as a quoted Go string in a
// code span (see code), so a name cannot add a heading, close a span or
// reverse the text around it.
package pathreport

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/oit-cyber/fiach/internal/cve"
	"github.com/oit-cyber/fiach/internal/evidence"
	"github.com/oit-cyber/fiach/internal/graph"
)

// Format names the JSON report version.
const Format = "fiach.paths.v1"

// Report is one query result in a form that a person can read and a tool can
// parse. Paths, bridges, flows and vulnerabilities name hosts by key. Hosts
// holds what the report knows of each key.
type Report struct {
	Format      string    `json:"format"`
	Query       string    `json:"query"`
	GeneratedAt time.Time `json:"generated_at"`
	ToolVersion string    `json:"tool_version"`
	HopLimit    int       `json:"hop_limit"`
	ResultCap   int       `json:"result_cap"`
	// CVELoaded is false when no load had a CVE bundle. Then the software was
	// not checked, and the report never reads that as "no CVE".
	CVELoaded bool `json:"cve_loaded"`
	// CVEStale is true when the store holds CVE data that another matcher
	// version wrote. The software was not checked, and the CVE data must be
	// loaded again with this build.
	CVEStale    bool   `json:"cve_stale"`
	CVEDataAsOf string `json:"cve_data_as_of"`
	CVECommit   string `json:"cve_commit"`
	CVERecords  int    `json:"cve_records"`
	CVEUnparsed int    `json:"cve_unparsed"`
	// Capped: the list of results was cut to ResultCap. PeersCapped: the list of
	// unknown peers was cut. UnknownZoneFlowsCapped: the list of flows with an
	// end in no known zone was cut. Each is stated on its own.
	Capped                 bool `json:"capped"`
	PeersCapped            bool `json:"unknown_peers_capped"`
	UnknownZoneFlowsCapped bool `json:"unknown_zone_flows_capped"`
	// Inputs are the SHA-256 values of the input files of the last load.
	Inputs Inputs `json:"inputs"`
	// InventoryVersion is the header version of the inventory of the last
	// load. A version 2 inventory has no zones and no OT firmware.
	InventoryVersion int             `json:"inventory_version"`
	Notes            []string        `json:"notes"`
	Coverage         []CoverageEntry `json:"coverage"`
	Hosts            map[string]Host `json:"hosts"`
	Paths            []Path          `json:"paths"`
	UnknownPeers     []Path          `json:"unknown_peers"`
	Bridges          []Bridge        `json:"bridges"`
	Flows            []Flow          `json:"undeclared_flows"`
	UnknownZoneFlows []Flow          `json:"unknown_zone_flows"`
	Vulns            []Vuln          `json:"vulnerabilities"`
	// Unchecked holds the host keys whose software or firmware the CVE data did
	// not check.
	Unchecked []string `json:"unchecked"`
}

// Inputs names the input files of the last load by SHA-256. Each is in the
// evidence store. An empty value was not recorded.
type Inputs struct {
	Inventory string `json:"inventory_sha256"`
	Zones     string `json:"zones_sha256"`
	Conduits  string `json:"conduits_sha256"`
}

// Host is what the report knows of one host key. AssetIDClaimed is true when
// the asset ID is only what a responder said: the inventory does not confirm it.
type Host struct {
	AssetID        string   `json:"asset_id"`
	AssetIDClaimed bool     `json:"asset_id_claimed"`
	Addrs          []string `json:"addresses"`
	Class          string   `json:"class"`
	Zones          []string `json:"zones"`
	// Contradicted is true while a collection that claims this asset fails
	// the identity check. The host then counts as OT.
	Contradicted bool     `json:"contradicted"`
	Mismatches   []string `json:"mismatches"`
	// Former is true when the asset left the inventory. Its data stays in the
	// store, and the host counts as OT.
	Former bool `json:"left_inventory"`
}

// CoverageEntry says what the collection gave for one host.
type CoverageEntry struct {
	Host string `json:"host"`
	// Collected is true when a complete collection supplied the host.
	Collected      bool     `json:"collected"`
	Verified       bool     `json:"verified"`
	Complete       bool     `json:"complete"`
	ConnectionRows bool     `json:"connection_rows"`
	LogonRows      bool     `json:"logon_rows"`
	SoftwareRows   bool     `json:"software_rows"`
	Gaps           []string `json:"gaps"`
	// Contradicted and Mismatches: see Host.
	Contradicted bool     `json:"contradicted"`
	Mismatches   []string `json:"mismatches"`
	Former       bool     `json:"left_inventory"`
}

// Evidence points at the raw record behind a fact.
type Evidence struct {
	InputSHA256     string `json:"input_sha256"`
	CollectorSHA256 string `json:"collector_sha256"`
	Offset          int64  `json:"offset"`
	Length          int64  `json:"length"`
	RecordSHA256    string `json:"record_sha256"`
	Line            int64  `json:"line"`
}

// Hop is one edge of a path.
type Hop struct {
	From     string     `json:"from"`
	To       string     `json:"to"`
	Edge     string     `json:"edge"`
	Detail   []string   `json:"detail"`
	Evidence []Evidence `json:"evidence"`
}

// Path is the shortest path that the collected data shows. ViaUnknownPeer is
// true when it is joined at an unknown peer: two collections can share one
// address, so the join may be false.
type Path struct {
	Source         string   `json:"source"`
	Target         string   `json:"target"`
	Hops           []Hop    `json:"hops"`
	ZoneCrossings  []string `json:"zone_crossings"`
	ViaUnknownPeer bool     `json:"via_unknown_peer"`
}

// Account is an account as the logon rows spelled it.
type Account struct {
	Key    string `json:"key"`
	Name   string `json:"name"`
	Domain string `json:"domain"`
}

// Bridge is an account that reaches IT hosts and OT hosts.
type Bridge struct {
	Account    Account    `json:"account"`
	ITHosts    []string   `json:"it_hosts"`
	OTHosts    []string   `json:"ot_hosts"`
	ITEvidence []Evidence `json:"it_evidence"`
	OTEvidence []Evidence `json:"ot_evidence"`
}

// Flow is one service of a FLOWS_TO edge between two zones with no conduit.
type Flow struct {
	From     string     `json:"from"`
	To       string     `json:"to"`
	FromZone string     `json:"from_zone"`
	ToZone   string     `json:"to_zone"`
	Service  string     `json:"service"`
	Evidence []Evidence `json:"evidence"`
}

// Remedy is the suggestion for one CVE match. Fiach takes no action on it.
type Remedy struct {
	Patch       []string `json:"patch"`
	FixedIn     []string `json:"fixed_in"`
	Workarounds []string `json:"workarounds"`
	Controls    []string `json:"controls"`
	OTFirst     bool     `json:"ot_first"`
}

// Vuln is a path that passes through a host with a CVE match. Status is
// "affected" or "possible".
type Vuln struct {
	Path        Path   `json:"path"`
	Host        string `json:"host"`
	CVE         string `json:"cve"`
	Status      string `json:"status"`
	Remedy      Remedy `json:"remedy"`
	CVEDataAsOf string `json:"cve_data_as_of"`
	// Software names each matched program or firmware of the host.
	Software []Software `json:"software"`
}

// Software is one matched program or firmware, as the collection or the
// inventory spelled it.
type Software struct {
	Source  string   `json:"source"`
	Vendor  string   `json:"vendor"`
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Status  string   `json:"status"`
	FixedIn []string `json:"fixed_in"`
}

// The rule statements of a report. They are fixed text.
const (
	notePaths  = "A path crosses FLOWS_TO and REMOTE_LOGON edges only. It is the shortest path in the collected connections and logons."
	noteUnknwn = "A path that is joined at an unknown peer (an address in no inventory row and no zone) is flagged. Two collections can share one address, so such a join may be false."
	noteStones = "A host counts as a stepping stone when it is a hop of the path. The target counts as a stepping stone. The source does not."
	noteCVE    = "A match is affected or possible. A host that the CVE data did not check is listed as unchecked. Absence from this report does not show that a host has no CVE."
	noteAction = "Fiach takes no action from this report."
	noteInvV2  = "inventory version 2: no zones and no OT firmware. A host is placed in a zone by its address only, and no OT device has a product for the CVE match."
)

// Build makes the report of one query result. The CVE date comes from the
// result, which read it from the store.
func Build(r graph.Result, now time.Time, toolVersion string) Report {
	rep := Report{
		Format: Format, Query: r.Query, GeneratedAt: now.UTC(), ToolVersion: toolVersion,
		HopLimit: r.Limits.Hops, ResultCap: r.Limits.Max,
		CVELoaded: r.CVE.End != "", CVEStale: r.CVEStale, CVEDataAsOf: r.CVE.Date, CVECommit: r.CVE.Commit,
		CVERecords: r.CVE.Records, CVEUnparsed: r.CVE.Unparsed,
		Capped: r.Capped, PeersCapped: r.PeersCapped, UnknownZoneFlowsCapped: r.UnknownZoneFlowsCapped,
		Inputs:    Inputs{Inventory: r.Inputs.Inventory, Zones: r.Inputs.Zones, Conduits: r.Inputs.Conduits},
		Hosts:     make(map[string]Host, len(r.Hosts)),
		Unchecked: slices.Clone(r.Unchecked),
	}
	for key, h := range r.Hosts {
		rep.Hosts[key] = Host{
			AssetID: h.AssetID, AssetIDClaimed: !h.Verified && h.AssetID != "",
			Addrs: slices.Clone(h.Addrs), Class: h.Class, Zones: slices.Clone(h.Zones),
			Contradicted: h.Contradicted, Mismatches: slices.Clone(h.Mismatches), Former: h.Former,
		}
	}
	rep.InventoryVersion = r.InventoryVersion
	rep.Notes = notesOf(r.Query)
	if r.InventoryVersion == 2 {
		rep.Notes = append(rep.Notes, noteInvV2)
	}
	for _, c := range r.Coverage {
		rep.Coverage = append(rep.Coverage, CoverageEntry{
			Host: c.HostKey, Collected: c.Collected, Verified: c.Verified, Complete: c.Complete,
			ConnectionRows: c.Connections, LogonRows: c.Logons, SoftwareRows: c.Software, Gaps: slices.Clone(c.Gaps),
			Contradicted: c.Contradicted, Mismatches: slices.Clone(c.Mismatches), Former: c.Former,
		})
	}
	for _, p := range r.Paths {
		rep.Paths = append(rep.Paths, pathOf(p))
	}
	for _, p := range r.UnknownPeers {
		rep.UnknownPeers = append(rep.UnknownPeers, pathOf(p))
	}
	for _, b := range r.Bridges {
		rep.Bridges = append(rep.Bridges, Bridge{
			Account: Account{Key: b.Account, Name: b.Name, Domain: b.Domain},
			ITHosts: slices.Clone(b.ITHosts), OTHosts: slices.Clone(b.OTHosts),
			ITEvidence: evidenceOf(b.ITRefs), OTEvidence: evidenceOf(b.OTRefs),
		})
	}
	rep.Flows = flowsOf(r.Flows)
	rep.UnknownZoneFlows = flowsOf(r.UnknownZoneFlows)
	for _, v := range r.Vulns {
		vuln := Vuln{
			Path: pathOf(v.Path), Host: v.Host, CVE: v.CVE, Status: v.Status, CVEDataAsOf: r.CVE.Date,
			Remedy: remedyOf(v.Remedy), Software: []Software{},
		}
		for _, sw := range v.Software {
			vuln.Software = append(vuln.Software, Software{
				Source: sw.Source, Vendor: sw.Vendor, Name: sw.Name, Version: sw.Version,
				Status: sw.Status, FixedIn: slices.Clone(sw.FixedIn),
			})
		}
		rep.Vulns = append(rep.Vulns, vuln)
	}
	return rep
}

// notesOf returns the rule statements that apply to a query.
func notesOf(query string) []string {
	switch query {
	case "reach-ot", "blast":
		return []string{notePaths, noteUnknwn, noteAction}
	case "vulnerable-stepping-stone":
		return []string{notePaths, noteUnknwn, noteStones, noteCVE, noteAction}
	}
	return []string{noteAction}
}

func pathOf(p graph.Path) Path {
	out := Path{Source: p.Source, Target: p.Target, ZoneCrossings: slices.Clone(p.ZoneCrossings), ViaUnknownPeer: p.ViaUnknownPeer}
	for _, h := range p.Hops {
		out.Hops = append(out.Hops, Hop{From: h.From, To: h.To, Edge: h.Edge, Detail: slices.Clone(h.Detail), Evidence: evidenceOf(h.Refs)})
	}
	return out
}

// evidenceOf drops SourceIDs: the input's author controls them, so no report
// relies on them.
func evidenceOf(refs []evidence.Ref) []Evidence {
	out := make([]Evidence, len(refs))
	for i, r := range refs {
		out[i] = Evidence{
			InputSHA256: r.InputSHA256, CollectorSHA256: r.CollectorSHA256, Offset: r.Offset,
			Length: r.Length, RecordSHA256: r.RecordSHA256, Line: r.Line,
		}
	}
	return out
}

func remedyOf(r cve.Remedy) Remedy {
	return Remedy{
		Patch: slices.Clone(r.Patch), FixedIn: slices.Clone(r.FixedIn), Workarounds: slices.Clone(r.Workarounds),
		Controls: slices.Clone(r.Controls), OTFirst: r.OTFirst,
	}
}

// errEncode carries no input bytes: a string that json refuses may be hostile.
var errEncode = errors.New("pathreport: a string in the report is not valid UTF-8")

// JSON returns the report as JSON. Every non-ASCII rune is a \u escape, so a
// terminal that shows the file cannot act on a right-to-left override.
func (r Report) JSON() ([]byte, error) {
	b, err := json.Marshal(r, json.Deterministic(true), jsontext.WithIndent("  "))
	if err != nil {
		return nil, errEncode
	}
	return append(asciiJSON(b), '\n'), nil
}

// asciiJSON writes every non-ASCII rune of valid JSON as a \u escape (a
// surrogate pair above U+FFFF). Outside strings, valid JSON is ASCII, so only
// string contents change, and a decoder reads back the same text.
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
		if r > 0xFFFF {
			hi, lo := utf16.EncodeRune(r)
			out = fmt.Appendf(out, `\u%04x\u%04x`, hi, lo)
			continue
		}
		out = fmt.Appendf(out, `\u%04x`, r)
	}
	return out
}

func flowsOf(flows []graph.UndeclaredFlow) []Flow {
	var out []Flow
	for _, f := range flows {
		out = append(out, Flow{
			From: f.From, To: f.To, FromZone: f.FromZone, ToZone: f.ToZone, Service: f.Service, Evidence: evidenceOf(f.Refs),
		})
	}
	return out
}
