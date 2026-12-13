package graph

import (
	"cmp"
	"errors"
	"maps"
	"slices"

	"github.com/dd0wney/graphdb/pkg/storage"

	"github.com/oit-cyber/fiach/internal/cve"
)

// completeCollectionNodes returns the Collection nodes whose status is
// complete, by node ID, and the set of their keys.
func (s *Store) completeCollectionNodes() (byID map[uint64]*storage.Node, keys map[string]bool, err error) {
	byID, keys, _, err = s.collectionNodes()
	return byID, keys, err
}

// collectionNodes is completeCollectionNodes that also returns the Collection
// nodes whose status is open.
func (s *Store) collectionNodes() (byID map[uint64]*storage.Node, keys map[string]bool, open []*storage.Node, err error) {
	nodes, err := s.gs.GetNodesByLabelForTenant(s.tenant, LabelCollection)
	if err != nil {
		return nil, nil, nil, errors.New("graph: read collections")
	}
	byID, keys = map[uint64]*storage.Node{}, map[string]bool{}
	for _, n := range nodes {
		status, err := n.Properties["status"].AsString()
		if err != nil {
			return nil, nil, nil, errors.New("graph: a Collection node has no status")
		}
		key, err := n.Properties[keyProperty].AsString()
		if err != nil {
			return nil, nil, nil, errors.New("graph: a Collection node has no key")
		}
		if status == statusComplete {
			byID[n.ID] = n
			keys[key] = true
		} else {
			open = append(open, n)
		}
	}
	return byID, keys, open, nil
}

// completeCollections returns the keys of the Collection nodes whose status
// is complete.
func (s *Store) completeCollections() (map[string]bool, error) {
	_, keys, err := s.completeCollectionNodes()
	return keys, err
}

// ErrStaleView means a Load began after the View was taken. A View answers
// no question after that: the Collections, the Meta node and the stamps that
// it reads no longer belong together.
var ErrStaleView = errors.New("graph: the View is stale: a Load began after it was taken")

// View is the reading side of a Store. It holds the complete Collection set
// and the Meta node as they were when View returned, so a walk of many nodes
// reads them once and not once for each call. It is valid until the next
// Load begins: after that, every method returns ErrStaleView, and a caller
// takes a new View. Every method reads under the tenant of the Store. Task 11
// reads the graph only through a View, never through the raw edges.
type View struct {
	s *Store
	// gen is the load generation of the Store when the View was made.
	gen uint64
	// complete holds the complete Collection nodes by node ID, and done their
	// keys.
	complete map[uint64]*storage.Node
	done     map[string]bool
	// meta is the CVE Meta node, or nil when no load wrote one or when another
	// matcher version wrote it (see cveStale).
	meta *storage.Node
	// cveStale is true when a Meta node exists that this build's matcher did
	// not write. Its answers came from other rules, so none of them is read.
	cveStale bool
	// inputs are the input hashes of the last load that ended, and
	// inventoryVersion the header version of its inventory.
	inputs           InputHashes
	inventoryVersion int
	// contradicted holds, by Host key, the sorted failed checks of each
	// inventory asset that a complete Collection contradicts.
	contradicted map[string][]string
}

// View reads the complete Collection set and the CVE Meta node once.
func (s *Store) View() (*View, error) {
	// The generation is read before the data, so a Load that begins during
	// the reads makes the View stale and not silently mixed.
	gen := s.loadGen.Load()
	byID, keys, open, err := s.collectionNodes()
	if err != nil {
		return nil, err
	}
	metas, err := s.gs.GetNodesByLabelForTenant(s.tenant, LabelMeta)
	if err != nil {
		return nil, errors.New("graph: read the Meta node")
	}
	contradicted, err := contradictions(byID, open)
	if err != nil {
		return nil, err
	}
	v := &View{s: s, gen: gen, complete: byID, done: keys, contradicted: contradicted}
	for _, m := range metas {
		switch propString(m.Properties, keyProperty) {
		case Key(LabelMeta, "cve"):
			// A Meta node with no matcher, or another one, is no CVE pass of
			// this build: the stamps agree with its basis, but the rules that
			// made them are not the rules that this build applies.
			if propString(m.Properties, "matcher") != cve.MatcherVersion {
				v.cveStale = true
				continue
			}
			v.meta = m
		case Key(LabelMeta, metaInputs):
			v.inputs = InputHashes{
				Inventory: propString(m.Properties, "inventory_sha256"),
				Zones:     propString(m.Properties, "zones_sha256"),
				Conduits:  propString(m.Properties, "conduits_sha256"),
			}
			if n, err := m.Properties["inventory_version"].AsInt(); err == nil {
				v.inventoryVersion = int(n)
			}
		}
	}
	return v, nil
}

// contradictions derives, from the Collections, the inventory assets that a
// Collection contradicts. An asset is contradicted while a Collection claims
// it and either names another Host as its own or reports a failed identity
// check. Nothing on the Host node records it, so a rerun that verifies the
// same zip clears it: the Collection then names the asset's Host and reports
// no failed check. The result holds, by Host key, the sorted union of the
// failed checks.
//
// An open Collection counts only to set a contradiction, never to clear one.
// Its stored claim is the claim of the last complete load, and its pending
// claim is the claim of the load that is not yet complete. Either one
// contradicts. A stopped reload therefore keeps the earlier answer, and only
// a reload that completes and verifies clears it.
func contradictions(complete map[uint64]*storage.Node, open []*storage.Node) (map[string][]string, error) {
	sets := map[string]map[string]bool{}
	add := func(n *storage.Node, prefix string) error {
		claimed := propString(n.Properties, prefix+"claimed_id")
		if claimed == "" {
			return errors.New("graph: a Collection node has no claimed_id")
		}
		var failed []string
		if raw, ok := n.Properties[prefix+"mismatches"]; ok {
			var err error
			if failed, err = decodeStrings(raw); err != nil {
				return err
			}
		}
		key := Key(LabelHost, claimed)
		if propString(n.Properties, prefix+"host") == key && len(failed) == 0 {
			return nil
		}
		if sets[key] == nil {
			sets[key] = map[string]bool{}
		}
		for _, m := range failed {
			sets[key][m] = true
		}
		return nil
	}
	for _, n := range complete {
		if err := add(n, ""); err != nil {
			return nil, err
		}
	}
	for _, n := range open {
		if err := add(n, ""); err != nil {
			return nil, err
		}
		if _, ok := n.Properties[pendingPrefix+"claimed_id"]; ok {
			if err := add(n, pendingPrefix); err != nil {
				return nil, err
			}
		}
	}
	out := make(map[string][]string, len(sets))
	for key, set := range sets {
		out[key] = slices.Sorted(maps.Keys(set))
	}
	return out, nil
}

// contradiction says whether a complete Collection contradicts the Host with
// this key, and names the failed checks.
func (v *View) contradiction(hostKey string) (bool, []string) {
	failed, ok := v.contradicted[hostKey]
	return ok, slices.Clone(failed)
}

// fresh returns ErrStaleView when a Load began after the View was made.
func (v *View) fresh() error {
	if v.s.loadGen.Load() != v.gen {
		return ErrStaleView
	}
	return nil
}

// visibleView returns the view of a raw edge that a query may use: the edge
// with its readable properties (services, service_stats, accounts,
// logon_stats, refs capped at maxEdgeRefs, ref_count) derived from the parts
// of the collections in done, and the parts of those collections only. The
// bool is false when no complete part remains. An edge with no parts, such as IN_ZONE, is always visible, and
// the view is the edge itself. The raw edge is never changed.
func visibleView(e *storage.Edge, done map[string]bool) (*storage.Edge, bool, error) {
	raw, hasParts := e.Properties[partsProp]
	if !hasParts {
		return e, true, nil
	}
	parts, err := decodeParts(raw)
	if err != nil {
		return nil, false, err
	}
	// The view keeps the parts of the complete collections and no other: the
	// parts of an open collection hold its services, process names, accounts
	// and references.
	for coll := range parts {
		if !done[coll] {
			delete(parts, coll)
		}
	}
	if len(parts) == 0 {
		return nil, false, nil
	}
	derived, err := deriveProps(parts, func(coll string) bool { return done[coll] })
	if err != nil {
		return nil, false, err
	}
	complete, err := listValue(parts)
	if err != nil {
		return nil, false, err
	}
	view := *e
	view.Properties = maps.Clone(e.Properties)
	maps.Copy(view.Properties, derived)
	view.Properties[partsProp] = complete
	return &view, true, nil
}

// VisibleOutgoing returns the visible view of the outgoing edges of one node
// that have one of the types. It is the only way to walk the data edges
// (FLOWS_TO, REMOTE_LOGON, LOGGED_ON, INSTALLED): a raw edge from
// GetOutgoingEdgesForTenant stores its per-collection parts only, and an
// edge whose collections are all still open is not returned.
//
// A node that a load wrote is reachable only through a visible edge. A peer
// Host, an unverified Host, an Account and a Software node can exist in the
// store because a load that stopped half-way wrote them. Never list nodes by
// label scan to find them: walk from a known node with this method or with
// VisibleIncoming.
func (v *View) VisibleOutgoing(from uint64, types ...string) ([]*storage.Edge, error) {
	if err := v.fresh(); err != nil {
		return nil, err
	}
	raw, err := v.s.gs.GetOutgoingEdgesForTenant(from, v.s.tenant)
	if err != nil {
		return nil, errors.New("graph: read edges")
	}
	return v.visible(raw, types)
}

// VisibleIncoming returns the visible view of the incoming edges of one node
// that have one of the types, derived as VisibleOutgoing derives it. LOGGED_ON
// goes from an Account to a Host, so a walk from a Host to its Accounts uses
// this method. Never list nodes by label scan: see VisibleOutgoing.
func (v *View) VisibleIncoming(to uint64, types ...string) ([]*storage.Edge, error) {
	if err := v.fresh(); err != nil {
		return nil, err
	}
	raw, err := v.s.gs.GetIncomingEdgesForTenant(to, v.s.tenant)
	if err != nil {
		return nil, errors.New("graph: read edges")
	}
	return v.visible(raw, types)
}

// visible keeps the edges of the types that have a complete part.
func (v *View) visible(raw []*storage.Edge, types []string) ([]*storage.Edge, error) {
	var out []*storage.Edge
	for _, e := range raw {
		if !slices.Contains(types, e.Type) {
			continue
		}
		view, ok, err := visibleView(e, v.done)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, view)
		}
	}
	return out, nil
}

// CollectionCoverage is what one complete Collection says about its host.
type CollectionCoverage struct {
	CollectionKey string
	Verified      bool
	// Complete is true only for a verified host whose collection has no gap
	// and no rejected row.
	Complete                      bool
	Connections, Logons, Software bool // at least one row was read
	Gaps                          []string
	FindingIDs                    []string
}

// HostCoverageView is what the complete Collections of one Host say. A Host
// that no complete Collection supplied is not collected: Collected is false
// and every other field is empty. A Host node holds no coverage itself,
// because a later collection of the same host would overwrite it.
type HostCoverageView struct {
	Collected bool
	// Verified and Complete are true if any complete Collection has them.
	Verified, Complete bool
	// Connections, Logons and Software are the OR over the Collections.
	Connections, Logons, Software bool
	// FindingIDs is the sorted union of the finding IDs.
	FindingIDs []string
	// Collections keeps each Collection's coverage and gaps with its key,
	// sorted by key.
	Collections []CollectionCoverage
	// Contradicted is true while a complete Collection claims this Host's
	// asset and fails the identity check. Mismatches names the failed
	// checks, sorted. A contradicted Host is OT.
	Contradicted bool
	Mismatches   []string
}

// CoverageOf derives the coverage and the findings of a Host from its
// complete Collections, through the FROM_COLLECTION edges. A Collection counts
// only when its own `host` property names this Host. An open
// Collection counts for nothing, even one that was complete before a rerun
// reopened it. Task 11 reads host coverage and findings only through this
// function.
func (v *View) CoverageOf(host uint64) (HostCoverageView, error) {
	if err := v.fresh(); err != nil {
		return HostCoverageView{}, err
	}
	hostNode, err := v.s.gs.GetNodeForTenant(host, v.s.tenant)
	if err != nil {
		return HostCoverageView{}, errors.New("graph: read a Host node")
	}
	hostKey, err := hostNode.Properties[keyProperty].AsString()
	if err != nil {
		return HostCoverageView{}, errors.New("graph: a Host node has no key")
	}
	edges, err := v.s.gs.GetOutgoingEdgesForTenant(host, v.s.tenant)
	if err != nil {
		return HostCoverageView{}, errors.New("graph: read edges")
	}
	var view HostCoverageView
	view.Contradicted, view.Mismatches = v.contradiction(hostKey)
	findings := map[string]bool{}
	for _, e := range edges {
		if e.Type != EdgeFromCollection {
			continue
		}
		// Only a complete Collection is in the map. A rerun can move a zip to
		// another Host and leaves the old FROM_COLLECTION edge, so the
		// Collection must also name this Host as its own.
		n, ok := v.complete[e.ToNodeID]
		if !ok {
			continue
		}
		if own, err := n.Properties["host"].AsString(); err != nil || own != hostKey {
			continue
		}
		cc, err := decodeCollectionCoverage(n.Properties)
		if err != nil {
			return HostCoverageView{}, err
		}
		view.Collected = true
		view.Verified = view.Verified || cc.Verified
		view.Complete = view.Complete || cc.Complete
		view.Connections = view.Connections || cc.Connections
		view.Logons = view.Logons || cc.Logons
		view.Software = view.Software || cc.Software
		for _, id := range cc.FindingIDs {
			findings[id] = true
		}
		view.Collections = append(view.Collections, cc)
	}
	view.FindingIDs = slices.Sorted(maps.Keys(findings))
	slices.SortFunc(view.Collections, func(a, b CollectionCoverage) int {
		return cmp.Compare(a.CollectionKey, b.CollectionKey)
	})
	return view, nil
}

func decodeCollectionCoverage(p map[string]storage.Value) (CollectionCoverage, error) {
	bad := errors.New("graph: a complete Collection node has a bad coverage property")
	key, err := p[keyProperty].AsString()
	if err != nil {
		return CollectionCoverage{}, bad
	}
	cc := CollectionCoverage{CollectionKey: key}
	for name, dst := range map[string]*bool{
		"verified": &cc.Verified, "complete": &cc.Complete, "has_connections": &cc.Connections,
		"has_logons": &cc.Logons, "has_software": &cc.Software,
	} {
		if *dst, err = p[name].AsBool(); err != nil {
			return CollectionCoverage{}, bad
		}
	}
	for name, dst := range map[string]*[]string{"gaps": &cc.Gaps, "finding_ids": &cc.FindingIDs} {
		if *dst, err = decodeStrings(p[name]); err != nil {
			return CollectionCoverage{}, bad
		}
	}
	return cc, nil
}
