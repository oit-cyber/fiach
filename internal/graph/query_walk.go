package graph

import (
	"cmp"
	"encoding/json/v2"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/dd0wney/graphdb/pkg/storage"

	"github.com/oit-cyber/fiach/internal/evidence"
)

// gapNotCollected is the coverage gap of a host that no complete Collection
// supplied. A query prints it so that "no path" is never read as "no
// connection": the graph holds nothing about the host's own connections.
const gapNotCollected = "no complete collection of this host is in the graph: its own connections and logons are not known"

// hostInfo is what a query needs of one Host node.
type hostInfo struct {
	id                   uint64
	key, assetID, zone   string
	ot, critical, listed bool
	// zones are the zone IDs of the IN_ZONE edges, sorted. A Host can be in
	// more than one: its inventory zone column and the zone prefix of each
	// address. The zone property keeps only the primary one. zoneOT is true
	// when any of them has class OT.
	zones  []string
	zoneOT bool
	// addrs is the ips property. claimed is true for a Host of a zip that the
	// inventory does not confirm: its asset ID is only what the responder said.
	addrs   []string
	claimed bool
	// contradicted is true while a complete Collection contradicts the
	// asset (see View.contradiction). mismatches names the failed checks.
	contradicted bool
	mismatches   []string
	// former is true for a Host whose asset left the inventory. No query
	// starts from it, and it is OT.
	former bool
}

// zoneSet is the sorted zones of the host for a query. A host in no zone is
// in the zone "unknown".
func (h *hostInfo) zoneSet() []string {
	if len(h.zones) == 0 {
		return []string{unknownZone}
	}
	return h.zones
}

// unknownPeer is a Host that neither the inventory nor a zone prefix holds.
// It is OT for the containment rule and is never an OT target of a query.
func (h *hostInfo) unknownPeer() bool {
	return !h.listed && (h.zone == "" || h.zone == unknownZone)
}

// otTarget is a Host that is OT by the class rule and is in the inventory or
// in a zone.
func (h *hostInfo) otTarget() bool { return h.ot && !h.unknownPeer() }

// hopEdge is one step of a walk: a visible FLOWS_TO or REMOTE_LOGON edge.
type hopEdge struct {
	from, to uint64
	typ      string
	detail   []string
	refs     []evidence.Ref
}

// step is how a walk reached a node.
type step struct {
	prev  uint64
	edge  hopEdge
	depth int
}

// walker holds what one query reads. It reads the graph only through its
// View, and caches each node that it reads, so that a query makes one read of
// a node. Nothing here is shared between queries.
type walker struct {
	v     *View
	s     *Store
	hosts map[uint64]*hostInfo
	byKey map[string]*hostInfo
	adj   map[uint64][]hopEdge
	// touched holds every host that the query looked at: a source, or a host
	// that a walk reached. Its coverage goes with the result.
	touched map[uint64]bool
	limits  Limits
	// accounts maps an Account key to "domain\name", read once on first use.
	accounts map[string]string
}

func newWalker(v *View) *walker {
	return &walker{v: v, s: v.s, hosts: map[uint64]*hostInfo{}, byKey: map[string]*hostInfo{}, adj: map[uint64][]hopEdge{}, touched: map[uint64]bool{}}
}

func propString(p map[string]storage.Value, name string) string {
	v, ok := p[name]
	if !ok {
		return ""
	}
	s, err := v.AsString()
	if err != nil {
		return ""
	}
	return s
}

func propBool(p map[string]storage.Value, name string) bool {
	v, ok := p[name]
	if !ok {
		return false
	}
	b, err := v.AsBool()
	return err == nil && b
}

func (w *walker) hostFromNode(n *storage.Node) (*hostInfo, error) {
	if h, ok := w.hosts[n.ID]; ok {
		return h, nil
	}
	key := propString(n.Properties, keyProperty)
	if key == "" {
		return nil, errors.New("graph: a Host node has no key")
	}
	h := &hostInfo{id: n.ID, key: key, zone: propString(n.Properties, "zone"), critical: propBool(n.Properties, "critical")}
	h.assetID = propString(n.Properties, "asset_id")
	_, h.listed = n.Properties["asset_id"]
	if v, ok := n.Properties[inventoryProp]; ok {
		in, err := v.AsBool()
		if err != nil {
			return nil, errors.New("graph: a Host node has a bad inventory property")
		}
		// An asset that left the inventory is no inventory Host any more.
		h.former = !in
		h.listed = h.listed && in
	}
	if h.assetID == "" {
		h.assetID = propString(n.Properties, "claimed_id")
		h.claimed = h.assetID != ""
	}
	if raw, ok := n.Properties["ips"]; ok {
		addrs, err := decodeStrings(raw)
		if err != nil {
			return nil, err
		}
		h.addrs = addrs
	}
	// The class rule: no positive IT tag is OT. A contradicted host is OT, and
	// so is a host whose asset left the inventory: the inventory no longer
	// gives it the IT tag, and its old Collection stays in the store.
	h.contradicted, h.mismatches = w.v.contradiction(key)
	h.ot = propString(n.Properties, "class") != "IT" || h.contradicted || h.former
	if err := w.readZones(h); err != nil {
		return nil, err
	}
	w.hosts[n.ID], w.byKey[key] = h, h
	return h, nil
}

// readZones fills the zone set of a host from its IN_ZONE edges. These are
// register edges with no parts, so they are always visible.
func (w *walker) readZones(h *hostInfo) error {
	edges, err := w.v.VisibleOutgoing(h.id, EdgeInZone)
	if err != nil {
		return err
	}
	for _, e := range edges {
		z, err := w.s.gs.GetNodeForTenant(e.ToNodeID, w.s.tenant)
		if err != nil {
			return errors.New("graph: read a Zone node")
		}
		h.zones = append(h.zones, propString(z.Properties, "id"))
		h.zoneOT = h.zoneOT || propString(z.Properties, "class") == "OT"
	}
	slices.Sort(h.zones)
	h.zones = slices.Compact(h.zones)
	return nil
}

func (w *walker) host(id uint64) (*hostInfo, error) {
	if h, ok := w.hosts[id]; ok {
		return h, nil
	}
	n, err := w.s.gs.GetNodeForTenant(id, w.s.tenant)
	if err != nil {
		return nil, errors.New("graph: read a Host node")
	}
	// A walk crosses Host to Host edges only. Any other node here means that
	// an edge type that is not a path edge got into the walk.
	if !slices.Contains(n.Labels, LabelHost) {
		return nil, errors.New("graph: a walk reached a node that is not a Host")
	}
	return w.hostFromNode(n)
}

// hostIndex reads the Host nodes once and returns them by key. A query never
// takes a source or a target from this list: it only turns the key that a
// complete Collection names into a node, and it picks the inventory hosts.
func (w *walker) hostIndex() (map[string]*hostInfo, error) {
	nodes, err := w.s.gs.GetNodesByLabelForTenant(w.s.tenant, LabelHost)
	if err != nil {
		return nil, errors.New("graph: read Host nodes")
	}
	out := make(map[string]*hostInfo, len(nodes))
	for _, n := range nodes {
		h, err := w.hostFromNode(n)
		if err != nil {
			return nil, err
		}
		out[h.key] = h
	}
	return out, nil
}

// candidates returns the hosts that a query starts from, in key order: the
// inventory Hosts, and the Hosts that complete Collections name. A peer Host
// is not a candidate: a walk reaches it only through a visible edge. A Host
// whose asset left the inventory is no candidate, even when a complete
// Collection names it: that Collection verified it against a row that is gone.
func (w *walker) candidates() ([]*hostInfo, error) {
	index, err := w.hostIndex()
	if err != nil {
		return nil, err
	}
	set := map[string]*hostInfo{}
	for key, h := range index {
		if h.listed {
			set[key] = h
		}
	}
	for _, c := range w.v.complete {
		key := propString(c.Properties, "host")
		h, ok := index[key]
		if !ok {
			return nil, errors.New("graph: a complete Collection names a Host that the store does not hold")
		}
		if h.former {
			continue
		}
		set[key] = h
	}
	out := slices.Collect(maps.Values(set))
	slices.SortFunc(out, func(a, b *hostInfo) int { return cmp.Compare(a.key, b.key) })
	for _, h := range out {
		w.touched[h.id] = true
	}
	return out, nil
}

func decodeRefs(e *storage.Edge) ([]evidence.Ref, error) {
	raw, ok := e.Properties["refs"]
	if !ok {
		return nil, nil
	}
	var refs []evidence.Ref
	if err := json.Unmarshal(raw.Data, &refs); err != nil {
		return nil, errors.New("graph: an edge view has a bad refs property")
	}
	return refs, nil
}

// edgeDetail is the sorted services of a FLOWS_TO edge, or the sorted account
// keys of a REMOTE_LOGON edge with the logon types.
// edgeDetail returns the services of a FLOWS_TO edge, or one line for each
// account of a REMOTE_LOGON edge: "domain\name type N". The account text is
// byte-exact from input. A display escapes it.
func (w *walker) edgeDetail(e *storage.Edge) ([]string, error) {
	bad := errors.New("graph: an edge view has a bad detail property")
	switch e.Type {
	case EdgeFlowsTo:
		raw, ok := e.Properties["services"]
		if !ok {
			return nil, nil
		}
		svc, err := decodeStrings(raw)
		if err != nil {
			return nil, bad
		}
		slices.Sort(svc)
		return svc, nil
	case EdgeRemoteLogon:
		raw, ok := e.Properties["logon_stats"]
		if !ok {
			return nil, nil
		}
		var stats []logonView
		if err := json.Unmarshal(raw.Data, &stats); err != nil {
			return nil, bad
		}
		out := make([]string, len(stats))
		for i, st := range stats {
			types := make([]string, len(st.Types))
			for j, t := range st.Types {
				types[j] = strconv.Itoa(t)
			}
			account, err := w.accountText(st.Account)
			if err != nil {
				return nil, err
			}
			out[i] = account + " type " + strings.Join(types, ",")
		}
		slices.Sort(out)
		return out, nil
	}
	return nil, nil
}

func (w *walker) hopEdgeOf(e *storage.Edge) (hopEdge, error) {
	detail, err := w.edgeDetail(e)
	if err != nil {
		return hopEdge{}, err
	}
	refs, err := decodeRefs(e)
	if err != nil {
		return hopEdge{}, err
	}
	if len(refs) > maxEdgeRefs {
		refs = refs[:maxEdgeRefs]
	}
	return hopEdge{from: e.FromNodeID, to: e.ToNodeID, typ: e.Type, detail: detail, refs: refs}, nil
}

// adjacent returns the visible path edges out of a host, in the key order of
// the far host and then edge type.
func (w *walker) adjacent(id uint64) ([]hopEdge, error) {
	if out, ok := w.adj[id]; ok {
		return out, nil
	}
	edges, err := w.v.VisibleOutgoing(id, EdgeFlowsTo, EdgeRemoteLogon)
	if err != nil {
		return nil, err
	}
	out := make([]hopEdge, 0, len(edges))
	for _, e := range edges {
		he, err := w.hopEdgeOf(e)
		if err != nil {
			return nil, err
		}
		out = append(out, he)
	}
	// Read each far host first, so that the sort needs no read.
	for _, e := range out {
		if _, err := w.host(e.to); err != nil {
			return nil, err
		}
	}
	slices.SortFunc(out, func(a, b hopEdge) int {
		return cmp.Or(cmp.Compare(w.hosts[a.to].key, w.hosts[b.to].key), cmp.Compare(a.typ, b.typ))
	})
	w.adj[id] = out
	return out, nil
}

// walk is a breadth-first search from src over the visible FLOWS_TO and
// REMOTE_LOGON edges, at most maxHops deep. Each host keeps the first edge
// that reached it, so a path is a shortest path, and the order of the
// neighbours makes the choice among equal paths the same on every run.
func (w *walker) walk(src uint64, maxHops int) (map[uint64]step, error) {
	steps := map[uint64]step{src: {}}
	w.touched[src] = true
	queue := []uint64{src}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		depth := steps[cur].depth
		if depth >= maxHops {
			continue
		}
		edges, err := w.adjacent(cur)
		if err != nil {
			return nil, err
		}
		for _, e := range edges {
			if _, seen := steps[e.to]; seen {
				continue
			}
			steps[e.to] = step{prev: cur, edge: e, depth: depth + 1}
			w.touched[e.to] = true
			queue = append(queue, e.to)
		}
	}
	return steps, nil
}

// reached returns the hosts that a walk reached, not the source, in key order.
func (w *walker) reached(src uint64, steps map[uint64]step) ([]*hostInfo, error) {
	var out []*hostInfo
	for id := range steps {
		if id == src {
			continue
		}
		h, err := w.host(id)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	slices.SortFunc(out, func(a, b *hostInfo) int { return cmp.Compare(a.key, b.key) })
	return out, nil
}

// pathTo builds the path from src to target out of the steps of a walk.
func (w *walker) pathTo(src, target uint64, steps map[uint64]step) (Path, error) {
	var edges []hopEdge
	for cur := target; cur != src; cur = steps[cur].prev {
		edges = append(edges, steps[cur].edge)
	}
	slices.Reverse(edges)
	srcHost, err := w.host(src)
	if err != nil {
		return Path{}, err
	}
	tgtHost, err := w.host(target)
	if err != nil {
		return Path{}, err
	}
	p := Path{Source: srcHost.key, Target: tgtHost.key, Hops: make([]Hop, len(edges))}
	prev := srcHost
	for i, e := range edges {
		next, err := w.host(e.to)
		if err != nil {
			return Path{}, err
		}
		p.Hops[i] = Hop{From: prev.key, To: next.key, Edge: e.typ, Detail: e.detail, Refs: e.refs}
		p.ZoneCrossings = append(p.ZoneCrossings, crossings(prev, next)...)
		// The end of a path is no stepping stone, so it does not count.
		if i < len(edges)-1 && next.unknownPeer() {
			p.ViaUnknownPeer = true
		}
		prev = next
	}
	return p, nil
}

// crossings names each zone that a hop enters: a zone of the far host that
// the near host is not in, in sorted order. The text is "from -> to", and
// from holds all zones of the near host, joined by a comma.
func crossings(from, to *hostInfo) []string {
	var out []string
	for _, z := range to.zoneSet() {
		if !slices.Contains(from.zoneSet(), z) {
			out = append(out, strings.Join(from.zoneSet(), ",")+" -> "+z)
		}
	}
	return out
}

// zoneIDs returns the zone ID of each Zone node, by node ID. The zone nodes
// are register data, so a label scan is safe here.
func (w *walker) zoneIDs() (map[uint64]string, error) {
	nodes, err := w.s.gs.GetNodesByLabelForTenant(w.s.tenant, LabelZone)
	if err != nil {
		return nil, errors.New("graph: read Zone nodes")
	}
	out := map[uint64]string{}
	for _, n := range nodes {
		out[n.ID] = propString(n.Properties, "id")
	}
	return out, nil
}

// coverage maps the complete Collections of each host that the query looked
// at to HostCoverage. A host that no complete Collection supplied reads as
// not collected, with the gap that says so.
func (w *walker) coverage() ([]HostCoverage, error) {
	hosts := make([]*hostInfo, 0, len(w.touched))
	for id := range w.touched {
		h, err := w.host(id)
		if err != nil {
			return nil, err
		}
		hosts = append(hosts, h)
	}
	slices.SortFunc(hosts, func(a, b *hostInfo) int { return cmp.Compare(a.key, b.key) })
	out := make([]HostCoverage, len(hosts))
	for i, h := range hosts {
		cov, err := w.v.CoverageOf(h.id)
		if err != nil {
			return nil, err
		}
		hc := HostCoverage{
			HostKey: h.key, AssetID: h.assetID, Collected: cov.Collected, Verified: cov.Verified, Complete: cov.Complete,
			Connections: cov.Connections, Logons: cov.Logons, Software: cov.Software,
			Contradicted: cov.Contradicted, Mismatches: cov.Mismatches, Former: h.former,
		}
		gaps := map[string]bool{}
		for _, c := range cov.Collections {
			for _, g := range c.Gaps {
				gaps[g] = true
			}
		}
		if !cov.Collected {
			gaps[gapNotCollected] = true
		}
		hc.Gaps = slices.Sorted(maps.Keys(gaps))
		out[i] = hc
	}
	return out, nil
}

// accountText names an Account by its key as "domain\name", the form a
// Windows logon uses.
func (w *walker) accountText(key string) (string, error) {
	if w.accounts == nil {
		nodes, err := w.s.gs.GetNodesByLabelForTenant(w.s.tenant, LabelAccount)
		if err != nil {
			return "", errors.New("graph: read Account nodes")
		}
		w.accounts = make(map[string]string, len(nodes))
		for _, n := range nodes {
			w.accounts[propString(n.Properties, keyProperty)] = propString(n.Properties, "domain") + `\` + propString(n.Properties, "name")
		}
	}
	text, ok := w.accounts[key]
	if !ok {
		return "", errors.New("graph: a logon edge names an account with no Account node")
	}
	return text, nil
}
