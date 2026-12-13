package pathreport

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/oit-cyber/fiach/internal/cve"
)

// maxEvidenceShown is how many evidence records the Markdown prints for one
// fact. The JSON holds all of them.
const maxEvidenceShown = 3

type printer func(format string, a ...any)

// Markdown returns the report for people. The coverage section comes first:
// a list of paths is only as good as the data behind it. Each name that came
// from input goes through code.
func (r Report) Markdown() []byte {
	var b strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }

	p("# Fiach path report: %s", text(r.Query))
	p("")
	p("Report format %s, generated %s by Fiach %s.", Format, r.GeneratedAt.Format(time.RFC3339), code(r.ToolVersion))

	r.markdownCoverage(p)
	r.markdownNotes(p)
	switch r.Query {
	case "credential-bridge":
		r.markdownBridges(p)
	case "undeclared-conduit":
		r.markdownFlows(p)
	case "vulnerable-stepping-stone":
		r.markdownVulns(p)
	default:
		r.markdownPaths(p)
	}
	return []byte(b.String())
}

func (r Report) markdownCoverage(p printer) {
	p("")
	p("## Coverage")
	p("")
	p("This report shows what the collected data shows. A host that gave no connection rows is not a host with no path.")
	p("")
	p("- Hop limit: %d. Result cap: %d.", r.HopLimit, r.ResultCap)
	if r.Capped {
		p("- The list of results is capped at %d. More results exist.", r.ResultCap)
	}
	if r.PeersCapped {
		p("- The list of unknown peers is capped at %d. More unknown peers exist.", r.ResultCap)
	}
	if r.UnknownZoneFlowsCapped {
		p("- The list of flows with an end in no known zone is capped at %d. More such flows exist.", r.ResultCap)
	}
	switch {
	case r.CVELoaded:
		p("- CVE data as of %s, commit %s, %d records, %d unparsed.", text(r.CVEDataAsOf), text(r.CVECommit), r.CVERecords, r.CVEUnparsed)
	case r.CVEStale:
		p("- The CVE data that the store holds came from another matcher version: the software was not checked. The CVE data must be loaded again with this build.")
	default:
		p("- The CVE data was not loaded: the software was not checked.")
	}
	if r.Inputs == (Inputs{}) {
		p("- Inputs of the last load: not recorded.")
	} else {
		p("- Inputs of the last load: inventory SHA-256 %s, zone register SHA-256 %s, conduit list SHA-256 %s.",
			hashText(r.Inputs.Inventory), hashText(r.Inputs.Zones), hashText(r.Inputs.Conduits))
	}
	p("")
	// A peer is a host that is not in the inventory and that no collection
	// supplied. A query can touch many, so they are a count for each zone.
	// The JSON keeps one entry for each peer.
	peers := map[string]int{}
	for _, c := range r.Coverage {
		if h, ok := r.Hosts[c.Host]; ok && !c.Collected && h.AssetID == "" {
			peers[zoneText(h.Zones)]++
			continue
		}
		if !c.Collected {
			// No collection is no failed identity check: NOT VERIFIED is
			// for a collection that failed it.
			p("- %s: not collected.", r.label(c.Host))
		} else {
			id := "identity verified"
			switch {
			case c.Former:
				// The old collection verified it, but the inventory no longer
				// lists the asset, so nothing confirms it as IT.
				id = "left the inventory (the host counts as OT)"
			case !c.Verified:
				id = "**NOT VERIFIED**"
			}
			p("- %s: %s, collection %s. Connections: %s. Logons: %s. Software: %s.",
				r.label(c.Host), id, complete(c.Complete),
				rows(c.ConnectionRows, "no connection rows"), rows(c.LogonRows, "no logon rows"), rows(c.SoftwareRows, "no software rows"))
		}
		if c.Contradicted {
			p("  - CONTRADICTED: a collection that claims this asset failed the identity check (%s). The host counts as OT.", codes(c.Mismatches))
		}
		for _, g := range c.Gaps {
			p("  - Gap: %s", text(g))
		}
	}
	for _, zones := range slices.Sorted(maps.Keys(peers)) {
		n, noun := peers[zones], "peers"
		if n == 1 {
			noun = "peer"
		}
		p("- %d %s %s: not in the inventory and not collected.", n, noun, zones)
	}
}

func zoneText(zones []string) string {
	switch len(zones) {
	case 0:
		return "with no zone"
	case 1:
		return "in zone " + code(zones[0])
	}
	return "in zones " + codes(zones)
}

func hashText(sha string) string {
	if sha == "" {
		return "not recorded"
	}
	return text(sha)
}

func complete(v bool) string {
	if v {
		return "complete"
	}
	return "incomplete"
}

func rows(have bool, none string) string {
	if have {
		return "rows read"
	}
	return none
}

func (r Report) markdownNotes(p printer) {
	p("")
	p("## Rules")
	p("")
	for _, n := range r.Notes {
		p("- %s", text(n))
	}
}

func (r Report) markdownPaths(p printer) {
	p("")
	p("## Paths")
	p("")
	if len(r.Paths) == 0 {
		p("No path in the collected connections and logons, within %d hops.", r.HopLimit)
		if r.Query == "reach-ot" {
			r.markdownExcluded(p)
		}
	}
	for i, path := range r.Paths {
		r.markdownPath(p, fmt.Sprintf("Path %d", i+1), path)
	}
	if len(r.UnknownPeers) == 0 {
		return
	}
	p("")
	p("## Unknown peers")
	p("")
	p("An unknown peer is an address in no inventory row and no zone. It is not an OT target. The report lists it so that no connection is dropped.")
	for i, path := range r.UnknownPeers {
		r.markdownPath(p, fmt.Sprintf("Peer path %d", i+1), path)
	}
}

// markdownExcluded names each host that is not a source of query 1 because
// no collection verifies it as IT: a contradicted inventory asset, or the host
// of a zip that the inventory does not confirm. "No path" must not hide them.
func (r Report) markdownExcluded(p printer) {
	var keys []string
	for key, h := range r.Hosts {
		if h.Contradicted || h.AssetIDClaimed || h.Former {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return
	}
	slices.Sort(keys)
	p("")
	p("These hosts are not sources of this query, because no collection verifies them as IT:")
	p("")
	for _, key := range keys {
		why := "not verified: the inventory does not confirm the collection"
		switch {
		case r.Hosts[key].Contradicted:
			why = "contradicted: a collection that claims the asset failed the identity check"
		case r.Hosts[key].Former:
			why = "left the inventory: the inventory no longer gives it the IT tag"
		}
		p("- %s: %s.", r.label(key), why)
	}
}

func (r Report) markdownPath(p printer, title string, path Path) {
	p("")
	p("### %s: %s to %s (hops: %d)", title, r.label(path.Source), r.label(path.Target), len(path.Hops))
	p("")
	if path.ViaUnknownPeer {
		p("- This path goes via an unknown peer. Two collections can share one address, so the join may be false.")
	}
	for _, z := range path.ZoneCrossings {
		p("- Zone crossing: %s", code(z))
	}
	for i, h := range path.Hops {
		p("- Hop %d: %s to %s by %s", i+1, r.label(h.From), r.label(h.To), text(h.Edge))
		for _, d := range h.Detail {
			p("  - %s", code(d))
		}
		evidenceLines(p, "  ", h.Evidence)
	}
}

func evidenceLines(p printer, indent string, refs []Evidence) {
	for i, e := range refs {
		if i == maxEvidenceShown {
			p("%s- and %d more evidence records in the JSON file", indent, len(refs)-i)
			return
		}
		p("%s- Evidence: input SHA-256 %s, offset %d, length %d, record SHA-256 %s, line %d",
			indent, text(e.InputSHA256), e.Offset, e.Length, text(e.RecordSHA256), e.Line)
	}
}

func (r Report) markdownBridges(p printer) {
	p("")
	p("## Credential bridges")
	p("")
	if len(r.Bridges) == 0 {
		p("No account in the collected logons reaches both IT hosts and OT hosts.")
	}
	for _, b := range r.Bridges {
		p("- Account %s", code(b.Account.Domain+`\`+b.Account.Name))
		p("  - IT hosts:")
		for _, h := range b.ITHosts {
			p("    - %s", r.label(h))
		}
		evidenceLines(p, "    ", b.ITEvidence)
		p("  - OT hosts:")
		for _, h := range b.OTHosts {
			p("    - %s", r.label(h))
		}
		evidenceLines(p, "    ", b.OTEvidence)
	}
}

func (r Report) markdownFlows(p printer) {
	p("")
	p("## Undeclared conduits")
	p("")
	if len(r.Flows) == 0 {
		p("No flow between known zones lacks a declared conduit in the collected connections.")
	}
	r.flowLines(p, r.Flows)
	p("")
	p("## Flows with an end in no known zone")
	p("")
	if len(r.UnknownZoneFlows) == 0 {
		p("No undeclared flow has an end in no known zone.")
	}
	r.flowLines(p, r.UnknownZoneFlows)
}

func (r Report) flowLines(p printer, flows []Flow) {
	for _, f := range flows {
		p("- %s (zone %s) to %s (zone %s), service %s", r.label(f.From), code(f.FromZone), r.label(f.To), code(f.ToZone), code(f.Service))
		evidenceLines(p, "  ", f.Evidence)
	}
}

func (r Report) markdownVulns(p printer) {
	p("")
	p("## Vulnerable stepping stones")
	p("")
	switch {
	case r.CVEStale:
		p("The CVE data came from another matcher version: the software was not checked, so this list is empty. The CVE data must be loaded again with this build.")
	case !r.CVELoaded:
		p("The CVE data was not loaded: the software was not checked, so this list is empty.")
	case len(r.Vulns) == 0:
		p("No path passes through a host with a match in the CVE data of %s. Hosts that the data did not check are listed below.", text(r.CVEDataAsOf))
	}
	for i, v := range r.Vulns {
		// The line ends with the date so that no reader sees a CVE without it.
		p("- Finding %d: %s %s on %s, path %s to %s, hops: %d. CVE data as of %s",
			i+1, code(v.CVE), text(v.Status), r.label(v.Host), r.label(v.Path.Source), r.label(v.Path.Target), len(v.Path.Hops), text(v.CVEDataAsOf))
		if v.Path.ViaUnknownPeer {
			p("  - This path goes via an unknown peer. The join may be false.")
		}
		for _, z := range v.Path.ZoneCrossings {
			p("  - Zone crossing: %s", code(z))
		}
		for _, sw := range v.Software {
			fixed := ""
			if len(sw.FixedIn) > 0 {
				fixed = ", fixed in " + codes(sw.FixedIn)
			}
			p("  - Software: source %s, vendor %s, name %s, version %s: %s%s",
				code(sw.Source), code(sw.Vendor), code(sw.Name), code(sw.Version), text(sw.Status), fixed)
		}
		remedyLines(p, v.Remedy)
	}
	if len(r.Unchecked) == 0 {
		return
	}
	p("")
	p("### Unchecked hosts")
	p("")
	p("The CVE data did not check the software or firmware of these hosts.")
	for _, h := range r.Unchecked {
		p("- %s", r.label(h))
	}
}

// remedyLines prints the remedy. Text that the CNA wrote is labelled so, so
// that a reader does not take it for advice from Fiach. Fiach's own note is the
// one Patch item that equals cve.PatchNoteOT.
func remedyLines(p printer, rm Remedy) {
	if rm.OTFirst {
		p("  - Remedy: the host is OT or unknown. Plan the change with the plant owner first.")
	}
	for _, item := range rm.Patch {
		label := "CNA solution"
		if item == cve.PatchNoteOT {
			label = "Patch note"
		}
		p("  - %s: %s", label, code(item))
	}
	for _, g := range []struct {
		name string
		list []string
	}{{"Fixed in", rm.FixedIn}, {"CNA workaround", rm.Workarounds}, {"Compensating control", rm.Controls}} {
		for _, item := range g.list {
			p("  - %s: %s", g.name, code(item))
		}
	}
}

// label names a host for a person: the asset ID (or the claimed asset ID of a
// host that the inventory does not confirm), then each address. A peer with no
// asset ID is named by its address. The key is the last resort.
func (r Report) label(key string) string {
	h, ok := r.Hosts[key]
	var parts []string
	switch {
	case ok && h.AssetID != "" && h.AssetIDClaimed:
		parts = append(parts, "claimed asset ID "+code(h.AssetID))
	case ok && h.AssetID != "":
		parts = append(parts, "asset "+code(h.AssetID))
	case ok && len(h.Addrs) > 0:
		parts = append(parts, "peer")
	default:
		parts = append(parts, "host key "+code(key))
	}
	if ok && len(h.Addrs) > 0 {
		var addrs []string
		for _, a := range h.Addrs {
			addrs = append(addrs, code(a))
		}
		parts = append(parts, "at "+strings.Join(addrs, " "))
	}
	if ok {
		zones := make([]string, len(h.Zones))
		for i, z := range h.Zones {
			zones[i] = code(z)
		}
		parts = append(parts, fmt.Sprintf("(%s, zones %s)", text(h.Class), strings.Join(zones, " ")))
	}
	return strings.Join(parts, " ")
}

// text shows a string that should be fixed text from Fiach, such as a gap or
// a date. If it holds anything but printable ASCII or holds a backtick, it is
// shown as code instead, so a caller's mistake cannot inject Markdown.
func text(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e || s[i] == '`' {
			return code(s)
		}
	}
	return s
}

// codes shows each string through code, joined by a comma and a space.
func codes(list []string) string {
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = code(s)
	}
	return strings.Join(out, ", ")
}

// code is the one escape function for names from input. It shows a string as
// a Markdown code span: a quoted Go string in ASCII, so control characters,
// newlines and bidirectional marks appear as escapes. A backtick would close
// the span, so it becomes \x60, which is the same byte in Go syntax.
func code(s string) string {
	return "`" + strings.ReplaceAll(strconv.QuoteToASCII(s), "`", `\x60`) + "`"
}
