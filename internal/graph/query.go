package graph

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/dd0wney/graphdb/pkg/storage"

	"github.com/oit-cyber/fiach/internal/asset"
	"github.com/oit-cyber/fiach/internal/cve"
	"github.com/oit-cyber/fiach/internal/evidence"
)

// maxHops is the largest hop limit that a query accepts.
const maxHops = 10

// Limits bound one query. Hops is the longest path in edges, and Max the most
// results in each list of the Result.
type Limits struct{ Hops, Max int }

// DefaultLimits are the limits of the spec.
var DefaultLimits = Limits{Hops: 6, Max: 1000}

func (l Limits) check() error {
	switch {
	case l.Hops < 1 || l.Hops > maxHops:
		return fmt.Errorf("graph: the hop limit is %d, want 1 to %d", l.Hops, maxHops)
	case l.Max < 1:
		return fmt.Errorf("graph: the result cap is %d, want at least 1", l.Max)
	}
	return nil
}

// Hop is one edge of a path. From and To are Host keys. Detail is the sorted
// services of a FLOWS_TO edge, or the sorted account keys of a REMOTE_LOGON
// edge, each with its logon types. Refs are the evidence references of the
// visible edge, at most 16.
type Hop struct {
	From, To, Edge string
	Detail         []string
	Refs           []evidence.Ref
}

// Path is a shortest path from Source to Target, as Host keys. A zone
// crossing is "from zones -> entered zone", in path order. A host in more
// than one zone gives one crossing for each zone that the hop enters, in
// sorted order. ViaUnknownPeer is true when an unknown peer is a stepping
// stone of the path, not its end: two collections can share one internet
// address, so the report must say that a path is joined there.
type Path struct {
	Source, Target string
	Hops           []Hop
	ZoneCrossings  []string
	ViaUnknownPeer bool
}

// Bridge is an account that reaches IT hosts and OT hosts. Account and the
// hosts are keys. OTHosts holds the OT targets that the account logged on to,
// and the OT targets that a host it logged on to has a FLOWS_TO edge into.
// ITRefs are the LOGGED_ON references of the IT hosts. OTRefs are the
// LOGGED_ON references of the OT hosts and the FLOWS_TO references of each
// flow into an OT host. Each list holds at most 16, shared as equally as
// possible between the hosts, so that every OT host keeps evidence while
// there are 16 or fewer hosts.
type Bridge struct {
	Account string
	// Name and Domain are the account as the logon rows spelled it, byte for
	// byte. Account is the node key, which names nothing to a reader.
	Name, Domain     string
	ITHosts, OTHosts []string
	ITRefs, OTRefs   []evidence.Ref
}

// UndeclaredFlow is one service of a FLOWS_TO edge between two zones that the
// register declares no conduit for. A zone that is not known reads as
// "unknown".
type UndeclaredFlow struct {
	From, To, FromZone, ToZone, Service string
	Refs                                []evidence.Ref
}

// VulnPath is a path that passes through a host with a CVE. Host is the key
// of that host, and Status is "affected" or "possible": the worse status of
// the matched software. Software holds one entry for each Software node of
// the host that the CVE matched, sorted.
type VulnPath struct {
	Path              Path
	Host, CVE, Status string
	Remedy            cve.Remedy
	Software          []MatchedSoftware
}

// MatchedSoftware is one Software node that a CVE matched: its fields as the
// collection or the inventory spelled them, byte for byte, and the status and
// fix versions of the match.
type MatchedSoftware struct {
	Source, Vendor, Name, Version, Status string
	FixedIn                               []string
}

// Result is what a query returns. Coverage names every host that the query
// looked at: an empty list of paths says "no path in what was collected", and
// Coverage says what was collected. CVE is read from the Meta node, and is
// empty when no load had a bundle. Unchecked is filled by
// VulnerableSteppingStones only: the hosts with software or firmware that the
// current CVE data did not check.
type Result struct {
	Query        string
	Paths        []Path
	Bridges      []Bridge
	Flows        []UndeclaredFlow
	Vulns        []VulnPath
	UnknownPeers []Path
	// UnknownZoneFlows holds the undeclared flows with an end in the zone
	// "unknown". They have their own list so that many unknown peers cannot
	// push a known crossing out of Flows.
	UnknownZoneFlows []UndeclaredFlow
	// Capped: a list of paths, bridges, flows or vulns was cut to Max.
	// PeersCapped: UnknownPeers was cut to Max. UnknownZoneFlowsCapped:
	// UnknownZoneFlows was cut to Max.
	Capped                 bool
	PeersCapped            bool
	UnknownZoneFlowsCapped bool
	Coverage               []HostCoverage
	CVE                    cve.End
	// CVEStale is true when the store holds CVE data that another matcher
	// version wrote. No software then reads as checked, and the CVE data must
	// be loaded again with this build.
	CVEStale  bool
	Unchecked []string
	// Hosts describes each host that the other fields name, by Host key, so
	// that a report can name a peer by its address.
	Hosts map[string]HostRef
	// Limits are the limits that the query ran with, so that a report can say
	// "within N hops".
	Limits Limits
	// Inputs are the SHA-256 values of the inventory, the zone register and
	// the conduit list of the last load. Each names a file in the evidence
	// store. An empty value was not recorded.
	Inputs InputHashes
	// InventoryVersion is the header version of the inventory of the last
	// load: 2 or 3, or 0 when no load recorded it.
	InventoryVersion int
}

// InputHashes names the input files of one load by their SHA-256.
type InputHashes struct{ Inventory, Zones, Conduits string }

// HostRef is what a report needs to name one host. AssetID is the inventory
// ID, or for a host that is not verified (Verified false) the ID that the
// responder claimed: a report must say so. Addrs is the ips property, Class
// is "IT" or "OT" by the class rule, and Zones is "unknown" for a host in no
// zone.
type HostRef struct {
	AssetID  string
	Addrs    []string
	Class    string
	Zones    []string
	Verified bool
	// Contradicted is true while a complete Collection claims this inventory
	// asset and fails the identity check. Mismatches names the failed checks.
	// A contradicted host is OT.
	Contradicted bool
	Mismatches   []string
	// Former is true for a host whose asset left the inventory. Its data stays
	// in the store, and it reads as OT, not as verified.
	Former bool
}

// begin checks the limits and opens the one View that a query uses.
func (s *Store) begin(l Limits) (*walker, error) {
	if err := l.check(); err != nil {
		return nil, err
	}
	v, err := s.View()
	if err != nil {
		return nil, err
	}
	w := newWalker(v)
	w.limits = l
	return w, nil
}

// finish adds the coverage and the CVE data to a result. It runs last, so
// that Coverage names every host that the query looked at.
func (w *walker) finish(res Result) (Result, error) {
	cov, err := w.coverage()
	if err != nil {
		return Result{}, err
	}
	res.Coverage = cov
	res.Limits = w.limits
	res.Inputs = w.v.inputs
	res.InventoryVersion = w.v.inventoryVersion
	if res.Hosts, err = w.hostRefs(res); err != nil {
		return Result{}, err
	}
	res.CVEStale = w.v.cveStale
	if meta := w.v.meta; meta != nil {
		// Meta holds no end marker: it is the bundle format name.
		res.CVE.End = cve.Format
		res.CVE.Commit = propString(meta.Properties, "commit")
		res.CVE.Date = propString(meta.Properties, "date")
		for name, dst := range map[string]*int{"records": &res.CVE.Records, "unparsed": &res.CVE.Unparsed} {
			n, err := meta.Properties[name].AsInt()
			if err != nil {
				return Result{}, errors.New("graph: the Meta node has a bad count")
			}
			*dst = int(n)
		}
	}
	return res, nil
}

// namedHosts returns the Host keys that a result names.
func namedHosts(res Result) map[string]bool {
	keys := map[string]bool{}
	addPath := func(p Path) {
		keys[p.Source], keys[p.Target] = true, true
		for _, h := range p.Hops {
			keys[h.From], keys[h.To] = true, true
		}
	}
	for _, p := range res.Paths {
		addPath(p)
	}
	for _, p := range res.UnknownPeers {
		addPath(p)
	}
	for _, v := range res.Vulns {
		addPath(v.Path)
		keys[v.Host] = true
	}
	for _, b := range res.Bridges {
		for _, k := range slices.Concat(b.ITHosts, b.OTHosts) {
			keys[k] = true
		}
	}
	for _, f := range slices.Concat(res.Flows, res.UnknownZoneFlows) {
		keys[f.From], keys[f.To] = true, true
	}
	for _, k := range res.Unchecked {
		keys[k] = true
	}
	for _, c := range res.Coverage {
		keys[c.HostKey] = true
	}
	return keys
}

// hostRefs describes every host that the result names. A key that the query
// did not read is an error: a result never names a host that it cannot describe.
func (w *walker) hostRefs(res Result) (map[string]HostRef, error) {
	out := map[string]HostRef{}
	for key := range namedHosts(res) {
		h, err := w.hostByKey(key)
		if err != nil {
			return nil, err
		}
		class := "IT"
		if h.ot {
			class = "OT"
		}
		out[key] = HostRef{
			AssetID: h.assetID, Addrs: slices.Clone(h.addrs), Class: class,
			Zones: slices.Clone(h.zoneSet()), Verified: !h.claimed,
			Contradicted: h.contradicted, Mismatches: slices.Clone(h.mismatches), Former: h.former,
		}
	}
	return out, nil
}

// capList cuts a list to max and says whether it cut.
func capList[T any](list []T, limit int) ([]T, bool) {
	if len(list) <= limit {
		return list, false
	}
	return list[:limit], true
}

// sortPaths puts the paths of one source in order: fewer hops first, then
// the target key.
func sortPaths(paths []Path) {
	slices.SortFunc(paths, func(a, b Path) int {
		return cmp.Or(cmp.Compare(a.Source, b.Source), cmp.Compare(len(a.Hops), len(b.Hops)), cmp.Compare(a.Target, b.Target))
	})
}

// otPaths walks from each source that pick accepts and returns the shortest
// path to each OT target, and the path to each unknown-zone peer that the
// walk reaches. The sources go in key order.
func (w *walker) otPaths(l Limits, pick func(*hostInfo) (bool, error)) (paths, unknown []Path, err error) {
	hosts, err := w.candidates()
	if err != nil {
		return nil, nil, err
	}
	for _, src := range hosts {
		ok, err := pick(src)
		if err != nil {
			return nil, nil, err
		}
		if !ok {
			continue
		}
		steps, err := w.walk(src.id, l.Hops)
		if err != nil {
			return nil, nil, err
		}
		reached, err := w.reached(src.id, steps)
		if err != nil {
			return nil, nil, err
		}
		for _, h := range reached {
			if !h.otTarget() && !h.unknownPeer() {
				continue
			}
			p, err := w.pathTo(src.id, h.id, steps)
			if err != nil {
				return nil, nil, err
			}
			if h.unknownPeer() {
				unknown = append(unknown, p)
			} else {
				paths = append(paths, p)
			}
		}
	}
	sortPaths(paths)
	sortPaths(unknown)
	return paths, unknown, nil
}

// ReachOT answers: from each IT host, what is the shortest path to each OT
// asset, and which zones does it cross. No path means no path in the
// collected connections and logons within the hop limit: Coverage says which
// hosts were collected.
func (s *Store) ReachOT(l Limits) (Result, error) {
	w, err := s.begin(l)
	if err != nil {
		return Result{}, err
	}
	paths, unknown, err := w.otPaths(l, func(h *hostInfo) (bool, error) { return !h.ot, nil })
	if err != nil {
		return Result{}, err
	}
	return w.finishPaths(Result{Query: "reach-ot"}, l, paths, unknown)
}

func (w *walker) finishPaths(res Result, l Limits, paths, unknown []Path) (Result, error) {
	res.Paths, res.Capped = capList(paths, l.Max)
	res.UnknownPeers, res.PeersCapped = capList(unknown, l.Max)
	return w.finish(res)
}

// hasFinding reports whether a complete Collection of the host holds a finding.
func (w *walker) hasFinding(h *hostInfo) (bool, error) {
	cov, err := w.v.CoverageOf(h.id)
	if err != nil {
		return false, err
	}
	return len(cov.FindingIDs) > 0, nil
}

// Blast answers: from each host with a finding, which OT assets are within
// the hop limit. The paths come ordered by hop count, then critical assets
// first. It ranks containment work and starts none.
func (s *Store) Blast(l Limits) (Result, error) {
	w, err := s.begin(l)
	if err != nil {
		return Result{}, err
	}
	paths, unknown, err := w.otPaths(l, w.hasFinding)
	if err != nil {
		return Result{}, err
	}
	if err := w.sortByCriticality(paths); err != nil {
		return Result{}, err
	}
	return w.finishPaths(Result{Query: "blast"}, l, paths, unknown)
}

// sortByCriticality orders paths by hop count, then critical targets first,
// then by keys.
func (w *walker) sortByCriticality(paths []Path) error {
	critical := map[string]bool{}
	for _, p := range paths {
		h, err := w.hostByKey(p.Target)
		if err != nil {
			return err
		}
		critical[p.Target] = h.critical
	}
	slices.SortFunc(paths, func(a, b Path) int {
		return cmp.Or(
			cmp.Compare(len(a.Hops), len(b.Hops)),
			cmpBoolFirst(critical[a.Target], critical[b.Target]),
			cmp.Compare(a.Source, b.Source), cmp.Compare(a.Target, b.Target))
	})
	return nil
}

// cmpBoolFirst orders true before false.
func cmpBoolFirst(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	}
	return 1
}

// hostByKey returns a host that the query already read, by key.
func (w *walker) hostByKey(key string) (*hostInfo, error) {
	if h, ok := w.byKey[key]; ok {
		return h, nil
	}
	return nil, errors.New("graph: a path names a Host that the query did not read")
}

// accountUse is what one account did, as the LOGGED_ON edges say: the hosts
// and the references of its logons on each host.
type accountUse struct {
	hosts map[uint64]*hostInfo
	refs  map[uint64][]evidence.Ref
}

// CredentialBridge answers: which accounts logged on to an IT host and to an
// OT host, or to a host with a FLOWS_TO edge into an OT host. It takes one
// hop from the account each way, and so does no path search. An OT host is an
// OT target as ReachOT says (OT by the class rule, in the inventory or in a
// zone), or a host in a zone of class OT. An unverified collected host and
// any other unknown peer is no OT target and no IT host.
func (s *Store) CredentialBridge(l Limits) (Result, error) {
	w, err := s.begin(l)
	if err != nil {
		return Result{}, err
	}
	hosts, err := w.candidates()
	if err != nil {
		return Result{}, err
	}
	accounts := map[uint64]*accountUse{}
	for _, h := range hosts {
		edges, err := w.v.VisibleIncoming(h.id, EdgeLoggedOn)
		if err != nil {
			return Result{}, err
		}
		for _, e := range edges {
			use := accounts[e.FromNodeID]
			if use == nil {
				use = &accountUse{hosts: map[uint64]*hostInfo{}, refs: map[uint64][]evidence.Ref{}}
				accounts[e.FromNodeID] = use
			}
			use.hosts[h.id] = h
			refs, err := decodeRefs(e)
			if err != nil {
				return Result{}, err
			}
			use.refs[h.id] = append(use.refs[h.id], refs...)
		}
	}
	ids, err := w.sortedAccounts(accounts)
	if err != nil {
		return Result{}, err
	}
	var bridges []Bridge
	for _, id := range ids {
		b, ok, err := w.bridgeOf(id, accounts[id])
		if err != nil {
			return Result{}, err
		}
		if ok {
			bridges = append(bridges, b)
		}
	}
	res := Result{Query: "credential-bridge"}
	res.Bridges, res.Capped = capList(bridges, l.Max)
	return w.finish(res)
}

// sortedAccounts returns the account node IDs in the order of their keys.
func (w *walker) sortedAccounts(accounts map[uint64]*accountUse) ([]uint64, error) {
	keys := map[uint64]string{}
	for id := range accounts {
		n, err := w.s.gs.GetNodeForTenant(id, w.s.tenant)
		if err != nil {
			return nil, errors.New("graph: read an Account node")
		}
		keys[id] = propString(n.Properties, keyProperty)
	}
	ids := slices.Collect(maps.Keys(accounts))
	slices.SortFunc(ids, func(a, b uint64) int { return cmp.Or(cmp.Compare(keys[a], keys[b]), cmp.Compare(a, b)) })
	return ids, nil
}

// bridgeSide holds the hosts of one side of a bridge and the evidence of
// each, by host key.
type bridgeSide map[string][]evidence.Ref

func (b bridgeSide) add(key string, refs []evidence.Ref) { b[key] = append(b[key], refs...) }

// refs returns at most maxEdgeRefs references: one from each host in key
// order, then the next from each host, and so on.
func (b bridgeSide) refs() []evidence.Ref {
	var out []evidence.Ref
	keys := slices.Sorted(maps.Keys(b))
	for round := 0; len(out) < maxEdgeRefs; round++ {
		added := false
		for _, k := range keys {
			if round < len(b[k]) && len(out) < maxEdgeRefs {
				out = append(out, b[k][round])
				added = true
			}
		}
		if !added {
			break
		}
	}
	return out
}

func (w *walker) bridgeOf(account uint64, use *accountUse) (Bridge, bool, error) {
	n, err := w.s.gs.GetNodeForTenant(account, w.s.tenant)
	if err != nil {
		return Bridge{}, false, errors.New("graph: read an Account node")
	}
	it, ot := bridgeSide{}, bridgeSide{}
	for _, h := range use.hosts {
		switch {
		case h.otTarget():
			ot.add(h.key, use.refs[h.id])
		case !h.ot:
			it.add(h.key, use.refs[h.id])
		}
		// A host that flows into an OT host is a way into OT even when the
		// account never logged on to the OT side. The flow is the evidence.
		edges, err := w.v.VisibleOutgoing(h.id, EdgeFlowsTo)
		if err != nil {
			return Bridge{}, false, err
		}
		for _, e := range edges {
			far, err := w.host(e.ToNodeID)
			if err != nil {
				return Bridge{}, false, err
			}
			w.touched[far.id] = true
			if !far.otTarget() && !far.zoneOT {
				continue
			}
			refs, err := decodeRefs(e)
			if err != nil {
				return Bridge{}, false, err
			}
			ot.add(far.key, refs)
		}
	}
	if len(it) == 0 || len(ot) == 0 {
		return Bridge{}, false, nil
	}
	return Bridge{
		Account: propString(n.Properties, keyProperty),
		Name:    propString(n.Properties, "name"), Domain: propString(n.Properties, "domain"),
		ITHosts: slices.Sorted(maps.Keys(it)), OTHosts: slices.Sorted(maps.Keys(ot)),
		ITRefs: it.refs(), OTRefs: ot.refs(),
	}, true, nil
}

// UndeclaredConduits answers: which FLOWS_TO edges cross between two zones
// with no matching CONDUIT (from zone, to zone, protocol and port). A flow
// with an end in no known zone is reported with the zone "unknown", in
// UnknownZoneFlows. The known crossings with an OT zone come first in Flows,
// so that the cap drops an IT-only crossing before one into OT. It checks
// one hop and does no path search.
func (s *Store) UndeclaredConduits(l Limits) (Result, error) {
	w, err := s.begin(l)
	if err != nil {
		return Result{}, err
	}
	declared, err := w.declaredConduits()
	if err != nil {
		return Result{}, err
	}
	otZones, err := w.otZones()
	if err != nil {
		return Result{}, err
	}
	hosts, err := w.candidates()
	if err != nil {
		return Result{}, err
	}
	seen := map[uint64]bool{}
	var flows, unknown []UndeclaredFlow
	for _, h := range hosts {
		for _, read := range []func(uint64, ...string) ([]*storage.Edge, error){w.v.VisibleOutgoing, w.v.VisibleIncoming} {
			edges, err := read(h.id, EdgeFlowsTo)
			if err != nil {
				return Result{}, err
			}
			for _, e := range edges {
				if seen[e.ID] {
					continue
				}
				seen[e.ID] = true
				found, err := w.undeclared(e, declared)
				if err != nil {
					return Result{}, err
				}
				for _, f := range found {
					if f.FromZone == unknownZone || f.ToZone == unknownZone {
						unknown = append(unknown, f)
					} else {
						flows = append(flows, f)
					}
				}
			}
		}
	}
	intoOT := func(f UndeclaredFlow) bool { return otZones[f.FromZone] || otZones[f.ToZone] }
	slices.SortFunc(flows, func(a, b UndeclaredFlow) int {
		// true sorts first: a crossing with an OT zone.
		if c := cmp.Compare(btoi(!intoOT(a)), btoi(!intoOT(b))); c != 0 {
			return c
		}
		return flowOrder(a, b)
	})
	slices.SortFunc(unknown, flowOrder)
	res := Result{Query: "undeclared-conduit"}
	res.Flows, res.Capped = capList(flows, l.Max)
	res.UnknownZoneFlows, res.UnknownZoneFlowsCapped = capList(unknown, l.Max)
	return w.finish(res)
}

func flowOrder(a, b UndeclaredFlow) int {
	return cmp.Or(cmp.Compare(a.From, b.From), cmp.Compare(a.To, b.To),
		cmp.Compare(a.FromZone, b.FromZone), cmp.Compare(a.ToZone, b.ToZone), cmp.Compare(a.Service, b.Service))
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// otZones returns the IDs of the zones whose class is OT.
func (w *walker) otZones() (map[string]bool, error) {
	nodes, err := w.s.gs.GetNodesByLabelForTenant(w.s.tenant, LabelZone)
	if err != nil {
		return nil, errors.New("graph: read Zone nodes")
	}
	out := map[string]bool{}
	for _, n := range nodes {
		if propString(n.Properties, "class") == "OT" {
			out[propString(n.Properties, "id")] = true
		}
	}
	return out, nil
}

// declaredConduits returns the services of each conduit, by "from zone" and
// "to zone" as a pair.
func (w *walker) declaredConduits() (map[[2]string]map[string]bool, error) {
	zoneID, err := w.zoneIDs()
	if err != nil {
		return nil, err
	}
	out := map[[2]string]map[string]bool{}
	for _, e := range w.s.gs.GetEdgesByTypeForTenant(w.s.tenant, EdgeConduit) {
		svc, err := decodeStrings(e.Properties["services"])
		if err != nil {
			return nil, err
		}
		pair := [2]string{zoneID[e.FromNodeID], zoneID[e.ToNodeID]}
		if out[pair] == nil {
			out[pair] = map[string]bool{}
		}
		for _, s := range svc {
			out[pair][s] = true
		}
	}
	return out, nil
}

// undeclared returns the services of one FLOWS_TO edge that no conduit
// declares, one row for each pair of different zones from the zone sets of
// the two ends. A flow inside one known zone is no crossing.
func (w *walker) undeclared(e *storage.Edge, declared map[[2]string]map[string]bool) ([]UndeclaredFlow, error) {
	from, err := w.host(e.FromNodeID)
	if err != nil {
		return nil, err
	}
	to, err := w.host(e.ToNodeID)
	if err != nil {
		return nil, err
	}
	w.touched[from.id], w.touched[to.id] = true, true
	services, err := w.edgeDetail(e)
	if err != nil {
		return nil, err
	}
	refs, err := decodeRefs(e)
	if err != nil {
		return nil, err
	}
	var out []UndeclaredFlow
	for _, fz := range from.zoneSet() {
		for _, tz := range to.zoneSet() {
			unknown := fz == unknownZone || tz == unknownZone
			if fz == tz && !unknown {
				continue
			}
			for _, svc := range services {
				if !unknown && declared[[2]string{fz, tz}][svc] {
					continue
				}
				out = append(out, UndeclaredFlow{From: from.key, To: to.key, FromZone: fz, ToZone: tz, Service: svc, Refs: refs})
			}
		}
	}
	return out, nil
}

// hostCVEs is what the CVE data says about the software of one host.
type hostCVEs struct {
	// matches holds one match for each CVE, the worse status kept, and
	// software the matched Software nodes of each CVE.
	matches   map[string]CVEMatch
	software  map[string][]MatchedSoftware
	unchecked bool
}

func (w *walker) cvesOf(h *hostInfo, cache map[uint64]hostCVEs) (hostCVEs, error) {
	if got, ok := cache[h.id]; ok {
		return got, nil
	}
	out := hostCVEs{matches: map[string]CVEMatch{}, software: map[string][]MatchedSoftware{}}
	edges, err := w.v.VisibleOutgoing(h.id, EdgeInstalled)
	if err != nil {
		return hostCVEs{}, err
	}
	for _, e := range edges {
		res, err := w.v.CVEResultOf(e.ToNodeID)
		if err != nil {
			return hostCVEs{}, err
		}
		if !res.Checked {
			out.unchecked = true
			continue
		}
		if len(res.Matches) == 0 {
			continue
		}
		sw, err := w.s.gs.GetNodeForTenant(e.ToNodeID, w.s.tenant)
		if err != nil {
			return hostCVEs{}, errors.New("graph: read a Software node")
		}
		for _, m := range res.Matches {
			if old, ok := out.matches[m.CVE]; !ok || (old.Status != "affected" && m.Status == "affected") {
				out.matches[m.CVE] = m
			}
			out.software[m.CVE] = append(out.software[m.CVE], MatchedSoftware{
				Source: propString(sw.Properties, "source"), Vendor: propString(sw.Properties, "vendor"),
				Name: propString(sw.Properties, "name"), Version: propString(sw.Properties, "version"),
				Status: m.Status, FixedIn: slices.Clone(m.FixedIn),
			})
		}
	}
	for _, list := range out.software {
		slices.SortFunc(list, func(a, b MatchedSoftware) int {
			return cmp.Or(cmp.Compare(a.Source, b.Source), cmp.Compare(a.Vendor, b.Vendor),
				cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version))
		})
	}
	cache[h.id] = out
	return out, nil
}

// VulnerableSteppingStones answers: which paths of ReachOT (from each IT
// host) and of Blast (from each host with a finding) pass through a host with
// a CVE. A host counts when it is a hop of the path, the target included and
// the source not. The results come ordered by the criticality of the OT
// target, then affected before possible, then hop count. Unchecked names the
// hosts whose software the CVE data did not check, so that a missing match is
// never read as "no CVE".
func (s *Store) VulnerableSteppingStones(l Limits) (Result, error) {
	w, err := s.begin(l)
	if err != nil {
		return Result{}, err
	}
	// The unknown peers of this walk are not OT paths and carry no CVE.
	paths, _, err := w.otPaths(l, func(h *hostInfo) (bool, error) {
		if !h.ot {
			return true, nil
		}
		return w.hasFinding(h)
	})
	if err != nil {
		return Result{}, err
	}
	cache := map[uint64]hostCVEs{}
	var vulns []VulnPath
	for _, p := range paths {
		for _, hop := range p.Hops {
			h, err := w.hostByKey(hop.To)
			if err != nil {
				return Result{}, err
			}
			found, err := w.cvesOf(h, cache)
			if err != nil {
				return Result{}, err
			}
			class := asset.ClassIT
			if h.ot {
				class = asset.ClassOT
			}
			for _, id := range slices.Sorted(maps.Keys(found.matches)) {
				m := found.matches[id]
				rec := cve.Record{ID: m.CVE, Solutions: m.Solutions, Workarounds: m.Workarounds, References: m.References}
				match := cve.Match{CVE: m.CVE, Status: m.Status, Rule: m.Rule, FixedIn: m.FixedIn}
				vulns = append(vulns, VulnPath{
					Path: p, Host: h.key, CVE: m.CVE, Status: m.Status, Remedy: cve.Remediation(rec, match, class),
					Software: slices.Clone(found.software[id]),
				})
			}
		}
	}
	if err := w.sortVulns(vulns); err != nil {
		return Result{}, err
	}
	res := Result{Query: "vulnerable-stepping-stone"}
	res.Vulns, res.Capped = capList(vulns, l.Max)
	if res.Unchecked, err = w.unchecked(cache); err != nil {
		return Result{}, err
	}
	return w.finish(res)
}

func (w *walker) sortVulns(vulns []VulnPath) error {
	critical := map[string]bool{}
	for _, v := range vulns {
		h, err := w.hostByKey(v.Path.Target)
		if err != nil {
			return err
		}
		critical[v.Path.Target] = h.critical
	}
	slices.SortFunc(vulns, func(a, b VulnPath) int {
		return cmp.Or(
			cmpBoolFirst(critical[a.Path.Target], critical[b.Path.Target]),
			cmpBoolFirst(a.Status == "affected", b.Status == "affected"),
			cmp.Compare(len(a.Path.Hops), len(b.Path.Hops)),
			cmp.Compare(a.Path.Source, b.Path.Source), cmp.Compare(a.Path.Target, b.Path.Target),
			cmp.Compare(a.Host, b.Host), cmp.Compare(a.CVE, b.CVE))
	})
	return nil
}

// unchecked returns, in key order, the hosts that the query looked at and
// whose software or firmware the current CVE data did not check.
func (w *walker) unchecked(cache map[uint64]hostCVEs) ([]string, error) {
	var out []string
	for id := range w.touched {
		h, err := w.host(id)
		if err != nil {
			return nil, err
		}
		found, err := w.cvesOf(h, cache)
		if err != nil {
			return nil, err
		}
		if found.unchecked {
			out = append(out, h.key)
		}
	}
	slices.Sort(out)
	return out, nil
}
