package graph

import (
	"cmp"
	"errors"
	"maps"
	"slices"

	"github.com/dd0wney/graphdb/pkg/storage"
)

// completeCollections returns the keys of the Collection nodes whose status
// is complete.
func (s *Store) completeCollections() (map[string]bool, error) {
	nodes, err := s.gs.GetNodesByLabelForTenant(s.tenant, LabelCollection)
	if err != nil {
		return nil, errors.New("graph: read collections")
	}
	done := map[string]bool{}
	for _, n := range nodes {
		status, err := n.Properties["status"].AsString()
		if err != nil {
			return nil, errors.New("graph: a Collection node has no status")
		}
		key, err := n.Properties[keyProperty].AsString()
		if err != nil {
			return nil, errors.New("graph: a Collection node has no key")
		}
		if status == statusComplete {
			done[key] = true
		}
	}
	return done, nil
}

// visibleView returns the view of a raw edge that a query may use: the edge
// with its readable properties (services, service_stats, accounts,
// logon_stats, refs capped at maxEdgeRefs, ref_count) derived from the parts
// of the collections in done. The bool is false when no complete part
// remains. An edge with no parts, such as IN_ZONE, is always visible, and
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
	visible := false
	for coll := range parts {
		visible = visible || done[coll]
	}
	if !visible {
		return nil, false, nil
	}
	derived, err := deriveProps(parts, func(coll string) bool { return done[coll] })
	if err != nil {
		return nil, false, err
	}
	view := *e
	view.Properties = maps.Clone(e.Properties)
	maps.Copy(view.Properties, derived)
	return &view, true, nil
}

// visibleEdges returns the visible view of every edge of one type.
func (s *Store) visibleEdges(edgeType string) ([]*storage.Edge, error) {
	done, err := s.completeCollections()
	if err != nil {
		return nil, err
	}
	var out []*storage.Edge
	for _, e := range s.gs.GetEdgesByTypeForTenant(s.tenant, edgeType) {
		view, ok, err := visibleView(e, done)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, view)
		}
	}
	return out, nil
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
// label scan to find them: walk from a known node with this method.
func (s *Store) VisibleOutgoing(from uint64, types ...string) ([]*storage.Edge, error) {
	done, err := s.completeCollections()
	if err != nil {
		return nil, err
	}
	raw, err := s.gs.GetOutgoingEdgesForTenant(from, s.tenant)
	if err != nil {
		return nil, errors.New("graph: read edges")
	}
	var out []*storage.Edge
	for _, e := range raw {
		if !slices.Contains(types, e.Type) {
			continue
		}
		view, ok, err := visibleView(e, done)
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
}

// CoverageOf derives the coverage and the findings of a Host from its
// complete Collections, through the FROM_COLLECTION edges. A Collection counts
// only when its own `host` property names this Host. An open
// Collection counts for nothing, even one that was complete before a rerun
// reopened it. Task 11 reads host coverage and findings only through this
// function.
func (s *Store) CoverageOf(host uint64) (HostCoverageView, error) {
	hostNode, err := s.gs.GetNodeForTenant(host, s.tenant)
	if err != nil {
		return HostCoverageView{}, errors.New("graph: read a Host node")
	}
	hostKey, err := hostNode.Properties[keyProperty].AsString()
	if err != nil {
		return HostCoverageView{}, errors.New("graph: a Host node has no key")
	}
	edges, err := s.gs.GetOutgoingEdgesForTenant(host, s.tenant)
	if err != nil {
		return HostCoverageView{}, errors.New("graph: read edges")
	}
	var view HostCoverageView
	findings := map[string]bool{}
	for _, e := range edges {
		if e.Type != EdgeFromCollection {
			continue
		}
		n, err := s.gs.GetNodeForTenant(e.ToNodeID, s.tenant)
		if err != nil {
			return HostCoverageView{}, errors.New("graph: read a Collection node")
		}
		if status, err := n.Properties["status"].AsString(); err != nil || status != statusComplete {
			continue
		}
		// A rerun can move a zip to another Host and leaves the old
		// FROM_COLLECTION edge. The Collection names its own Host.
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
