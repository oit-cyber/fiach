package graph

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/dd0wney/graphdb/pkg/storage"
)

// nodeWriter writes nodes by ID. graphdb's upsert scans every node of the
// label on each call, which is quadratic over a load, so the writer reads each
// label once into a key-to-node map and then creates or patches by ID. The
// uniqueness rule of each label stays registered: the map is what keeps a key
// unique here, because a plain create does not consult the rule. A label with
// two nodes under one key is an error, as it is for an upsert. Only one
// writer changes the store (the Fiach lock allows one).
type nodeWriter struct {
	s       *Store
	byLabel map[string]map[string]*storage.Node
}

func newNodeWriter(s *Store) *nodeWriter {
	return &nodeWriter{s: s, byLabel: map[string]map[string]*storage.Node{}}
}

// index returns the nodes of a label by key. It reads the label once.
func (w *nodeWriter) index(label string) (map[string]*storage.Node, error) {
	if m, ok := w.byLabel[label]; ok {
		return m, nil
	}
	nodes, err := w.s.gs.GetNodesByLabelForTenant(w.s.tenant, label)
	if err != nil {
		return nil, fmt.Errorf("graph: read %s nodes", label)
	}
	m := make(map[string]*storage.Node, len(nodes))
	for _, n := range nodes {
		key, err := n.Properties[keyProperty].AsString()
		if err != nil {
			return nil, fmt.Errorf("graph: a %s node has no key", label)
		}
		if _, dup := m[key]; dup {
			return nil, fmt.Errorf("graph: two %s nodes hold one key", label)
		}
		m[key] = n
	}
	w.byLabel[label] = m
	return m, nil
}

func sameValue(a, b storage.Value) bool { return a.Type == b.Type && bytes.Equal(a.Data, b.Data) }

// put creates the node, or patches the stored node with the properties that
// differ. A property that props omits keeps its stored value.
func (w *nodeWriter) put(label, key string, props map[string]storage.Value) (uint64, error) {
	idx, err := w.index(label)
	if err != nil {
		return 0, err
	}
	cur, ok := idx[key]
	if !ok {
		p := maps.Clone(props)
		if p == nil {
			p = map[string]storage.Value{}
		}
		p[keyProperty] = storage.StringValue(key)
		n, err := w.s.gs.CreateNodeWithTenant(w.s.tenant, []string{label}, p)
		if err != nil {
			return 0, fmt.Errorf("graph: write %s node: %w", label, err)
		}
		idx[key] = n
		return n.ID, nil
	}
	diff := map[string]storage.Value{}
	for name, v := range props {
		if old, has := cur.Properties[name]; !has || !sameValue(old, v) {
			diff[name] = v
		}
	}
	if len(diff) == 0 {
		return cur.ID, nil
	}
	if err := w.s.gs.PatchNodeForTenant(cur.ID, diff, nil, w.s.tenant); err != nil {
		return 0, fmt.Errorf("graph: write %s node: %w", label, err)
	}
	maps.Copy(cur.Properties, diff)
	return cur.ID, nil
}

// staleBasisProps returns the names, sorted, of the per-basis properties with
// this prefix that belong to another basis.
func staleBasisProps(props map[string]storage.Value, prefix, basis string) []string {
	var stale []string
	for name := range props {
		if strings.HasPrefix(name, prefix) && name != prefix+basis {
			stale = append(stale, name)
		}
	}
	slices.Sort(stale)
	return stale
}

// dropOtherBases removes the text and the match properties of every basis
// except the one that Meta now names. Without it, each new bundle would add
// one property to each matched CVE and edge for ever. It runs only after Meta
// moved, because until then the old basis is the trusted one. The edges stay:
// an edge with no match for the trusted basis is stale and never read.
func (w *nodeWriter) dropOtherBases(basis string) error {
	vulns, err := w.index(LabelVulnerability)
	if err != nil {
		return err
	}
	for _, n := range vulns {
		stale := staleBasisProps(n.Properties, textPrefix, basis)
		if len(stale) == 0 {
			continue
		}
		if err := w.s.gs.PatchNodeForTenant(n.ID, nil, stale, w.s.tenant); err != nil {
			return fmt.Errorf("graph: drop stale text: %w", err)
		}
		for _, name := range stale {
			delete(n.Properties, name)
		}
	}
	for _, e := range w.s.gs.GetEdgesByTypeForTenant(w.s.tenant, EdgeAffectedBy) {
		stale := staleBasisProps(e.Properties, matchPrefix, basis)
		if len(stale) == 0 {
			continue
		}
		if err := w.s.gs.PatchEdgeForTenant(e.ID, nil, stale, nil, w.s.tenant); err != nil {
			return fmt.Errorf("graph: drop stale match: %w", err)
		}
	}
	return nil
}

// claimProps are the properties that say whom a Collection claims to be and
// which identity checks failed. A reader derives the contradiction of an
// inventory asset from them (see contradictions).
var claimProps = []string{"claimed_id", "host", "mismatches"}

// pendingPrefix names the copy of a claim that an open Collection holds for
// the load in progress. The stored claim stays the claim of the last complete
// load until this one completes, so a stop never erases a contradiction.
const pendingPrefix = "pending_"

// openCollection writes the Collection node with status open. A Collection
// that the store holds keeps its seq and its stored claim, and a new claim
// goes to the pending_ properties. A new one takes the next number.
func (w *nodeWriter) openCollection(cp *collectionPlan) (uint64, error) {
	idx, err := w.index(LabelCollection)
	if err != nil {
		return 0, err
	}
	seq, next := int64(0), int64(1)
	for key, n := range idx {
		got, err := n.Properties["seq"].AsInt()
		if err != nil {
			return 0, errors.New("graph: a Collection node has no seq")
		}
		next = max(next, got+1)
		if key == cp.key {
			seq = got
		}
	}
	if seq == 0 {
		seq = next
	}
	props := maps.Clone(cp.props)
	props["status"] = storage.StringValue(statusOpen)
	props["seq"] = storage.IntValue(seq)
	_, stored := idx[cp.key]
	for _, name := range claimProps {
		props[pendingPrefix+name] = props[name]
		if stored {
			delete(props, name)
		}
	}
	return w.put(LabelCollection, cp.key, props)
}

// edgeWriter finds the edges that the store already holds. It reads the
// edges of a node once, because only this writer changes them (the Fiach
// lock allows one).
type edgeWriter struct {
	s      *Store
	byFrom map[uint64]map[edgeSlot]*storage.Edge
}

type edgeSlot struct {
	to  uint64
	typ string
}

func (w *edgeWriter) existing(from, to uint64, typ string) (*storage.Edge, error) {
	slots, ok := w.byFrom[from]
	if !ok {
		edges, err := w.s.gs.GetOutgoingEdgesForTenant(from, w.s.tenant)
		if err != nil {
			return nil, errors.New("graph: read edges")
		}
		slots = make(map[edgeSlot]*storage.Edge, len(edges))
		for _, e := range edges {
			slots[edgeSlot{e.ToNodeID, e.Type}] = e
		}
		w.byFrom[from] = slots
	}
	return slots[edgeSlot{to, typ}], nil
}

// write writes edge spec. The parts of this load replace the stored parts of
// the same collections, so a rerun does not count a row twice.
func (w *edgeWriter) write(id edgeID, es *edgeSpec, from, to uint64) error {
	props := maps.Clone(es.props)
	if props == nil {
		props = map[string]storage.Value{}
	}
	cur, err := w.existing(from, to, id.typ)
	if err != nil {
		return err
	}
	if es.parts != nil {
		parts := map[string]*edgePart{}
		if cur != nil {
			if raw, ok := cur.Properties[partsProp]; ok {
				if parts, err = decodeParts(raw); err != nil {
					return err
				}
			}
		}
		maps.Copy(parts, es.parts)
		// The edge stores the parts and nothing derived from them: a derived
		// value would cover open collections too. A reader derives the view
		// from the complete collections only (see visibleView).
		if props[partsProp], err = listValue(parts); err != nil {
			return err
		}
	}
	e, _, err := w.s.gs.UpsertEdgeWithTenant(w.s.tenant, from, to, id.typ, props, 1)
	if err != nil {
		return fmt.Errorf("graph: write %s edge: %w", id.typ, err)
	}
	w.byFrom[from][edgeSlot{to, id.typ}] = e
	return nil
}

// dropOtherConduits deletes every stored CONDUIT edge that this load did not
// write. The zone register is not per collection, so a load replaces the
// whole conduit set: a conduit that the site removed must not stay.
func (s *Store) dropOtherConduits(kept map[[2]uint64]bool) error {
	for _, e := range s.gs.GetEdgesByTypeForTenant(s.tenant, EdgeConduit) {
		if kept[[2]uint64{e.FromNodeID, e.ToNodeID}] {
			continue
		}
		if err := s.gs.DeleteEdgeForTenant(e.ID, s.tenant); err != nil {
			return errors.New("graph: delete a stale CONDUIT edge")
		}
	}
	return nil
}

// partEdgeTypes are the edge types that hold a part for each collection.
var partEdgeTypes = []string{EdgeFlowsTo, EdgeRemoteLogon, EdgeLoggedOn, EdgeInstalled}

// storedEdge names a stored edge by type and end node IDs.
type storedEdge struct {
	typ      string
	from, to uint64
}

// dropStaleParts makes the store hold, for each Collection of this load, the
// parts that this load gives it and no other. A rerun of a zip can give
// another Host or another peer key (a fixed claim, an inventory or zone
// change), so the part of the Collection in an edge that the plan does not
// hold is removed, and an edge with no part left is deleted. The
// FROM_COLLECTION edges into the Collection from any Host but its own go too.
// It runs while the Collections are open, so no query reads a half state.
func (s *Store) dropStaleParts(p *plan, ids map[nodeID]uint64) error {
	reloaded := map[string]bool{}
	for _, cp := range p.collections {
		reloaded[cp.key] = true
	}
	planned := map[storedEdge]map[string]*edgePart{}
	for id, es := range p.edges {
		if es.parts != nil {
			planned[storedEdge{id.typ, ids[id.from], ids[id.to]}] = es.parts
		}
	}
	for _, typ := range partEdgeTypes {
		for _, e := range s.gs.GetEdgesByTypeForTenant(s.tenant, typ) {
			if err := s.dropStalePartsOf(e, reloaded, planned[storedEdge{typ, e.FromNodeID, e.ToNodeID}]); err != nil {
				return err
			}
		}
	}
	for _, cp := range p.collections {
		in, err := s.gs.GetIncomingEdgesForTenant(ids[nodeID{LabelCollection, cp.key}], s.tenant)
		if err != nil {
			return errors.New("graph: read edges")
		}
		for _, e := range in {
			if e.Type != EdgeFromCollection || e.FromNodeID == ids[cp.host] {
				continue
			}
			if err := s.gs.DeleteEdgeForTenant(e.ID, s.tenant); err != nil {
				return errors.New("graph: delete a stale FROM_COLLECTION edge")
			}
		}
	}
	return nil
}

// dropStalePartsOf removes from one stored edge the part of each reloaded
// Collection that keep does not hold.
func (s *Store) dropStalePartsOf(e *storage.Edge, reloaded map[string]bool, keep map[string]*edgePart) error {
	raw, ok := e.Properties[partsProp]
	if !ok {
		return nil
	}
	parts, err := decodeParts(raw)
	if err != nil {
		return err
	}
	changed := false
	for coll := range parts {
		if _, kept := keep[coll]; reloaded[coll] && !kept {
			delete(parts, coll)
			changed = true
		}
	}
	switch {
	case !changed:
		return nil
	case len(parts) == 0:
		if err := s.gs.DeleteEdgeForTenant(e.ID, s.tenant); err != nil {
			return fmt.Errorf("graph: delete a stale %s edge", e.Type)
		}
		return nil
	}
	val, err := listValue(parts)
	if err != nil {
		return err
	}
	if err := s.gs.PatchEdgeForTenant(e.ID, map[string]storage.Value{partsProp: val}, nil, nil, s.tenant); err != nil {
		return fmt.Errorf("graph: drop a stale part of a %s edge", e.Type)
	}
	return nil
}

// metaInputs names the Meta node that holds the input hashes of the last load.
const metaInputs = "inputs"

// inventoryProp is the Host property that says whether the asset is in the
// inventory of the last load. A Host from an earlier build has no such
// property and counts as in the inventory until the next load.
const inventoryProp = "inventory"

// dropStaleInventory makes the store hold the inventory of this load and no
// earlier one. Each Host with an asset ID loses the plain edges that came
// from an inventory row (IN_ZONE, and INSTALLED with no parts) and that this
// load does not write: a changed zone or firmware must not stay beside the
// new one. A Host whose asset is not in this inventory is marked out of it,
// so no query starts from it. The register and the inventory are not per
// collection, so this is the whole set, as for the conduits.
func (s *Store) dropStaleInventory(p *plan, ids map[nodeID]uint64, nw *nodeWriter) error {
	planned := map[storedEdge]bool{}
	for id, es := range p.edges {
		if es.parts == nil {
			planned[storedEdge{id.typ, ids[id.from], ids[id.to]}] = true
		}
	}
	hosts, err := nw.index(LabelHost)
	if err != nil {
		return err
	}
	for _, key := range slices.Sorted(maps.Keys(hosts)) {
		n := hosts[key]
		if _, listed := n.Properties["asset_id"]; !listed {
			continue
		}
		if _, current := p.nodes[nodeID{LabelHost, key}]; !current {
			if _, err := nw.put(LabelHost, key, map[string]storage.Value{inventoryProp: storage.BoolValue(false)}); err != nil {
				return err
			}
		}
		out, err := s.gs.GetOutgoingEdgesForTenant(n.ID, s.tenant)
		if err != nil {
			return errors.New("graph: read edges")
		}
		for _, e := range out {
			_, hasParts := e.Properties[partsProp]
			fromRow := e.Type == EdgeInZone || (e.Type == EdgeInstalled && !hasParts)
			if !fromRow || planned[storedEdge{e.Type, e.FromNodeID, e.ToNodeID}] {
				continue
			}
			if err := s.gs.DeleteEdgeForTenant(e.ID, s.tenant); err != nil {
				return fmt.Errorf("graph: delete a stale %s edge", e.Type)
			}
		}
	}
	return nil
}

// write follows the import mode of hunter-killer.md: collections open, the
// data, then each collection complete with its coverage.
func (s *Store) write(p *plan) error {
	ids := map[nodeID]uint64{}
	nw := newNodeWriter(s)
	for _, cp := range p.collections {
		id, err := nw.openCollection(cp)
		if err != nil {
			return err
		}
		ids[nodeID{LabelCollection, cp.key}] = id
	}
	for _, n := range sortedNodeIDs(p.nodes) {
		id, err := nw.put(n.label, n.key, p.nodes[n])
		if err != nil {
			return err
		}
		ids[n] = id
	}

	w := &edgeWriter{s: s, byFrom: map[uint64]map[edgeSlot]*storage.Edge{}}
	conduits := map[[2]uint64]bool{} // CONDUIT edges of this load, by (from, to)
	edgeIDs := slices.SortedFunc(maps.Keys(p.edges), edgeID.compare)
	for _, id := range edgeIDs {
		from, okFrom := ids[id.from]
		to, okTo := ids[id.to]
		if !okFrom || !okTo {
			return errors.New("graph: an edge names a node that the plan does not hold")
		}
		if err := w.write(id, p.edges[id], from, to); err != nil {
			return err
		}
		if id.typ == EdgeConduit {
			conduits[[2]uint64{from, to}] = true
		}
	}
	if err := s.dropOtherConduits(conduits); err != nil {
		return err
	}
	if err := s.dropStaleParts(p, ids); err != nil {
		return err
	}
	if err := s.dropStaleInventory(p, ids, nw); err != nil {
		return err
	}

	if s.afterData != nil {
		if err := s.afterData(); err != nil {
			return err
		}
	}
	// The stamps come after every AFFECTED_BY edge and before Meta. Meta can
	// stay as it is (the same bundle again), so a stamp written before the
	// edges would make a stop show "checked, no CVE" for software that the
	// load never matched.
	for _, key := range slices.Sorted(maps.Keys(p.stamps)) {
		if _, err := nw.put(LabelSoftware, key, p.stamps[key]); err != nil {
			return err
		}
	}
	if s.afterStamps != nil {
		if err := s.afterStamps(); err != nil {
			return err
		}
	}
	// One write per Collection sets the coverage and the status together, so
	// no reader sees coverage on an open Collection or a complete one without.
	if p.meta != nil {
		if _, err := nw.put(LabelMeta, Key(LabelMeta, "cve"), p.meta); err != nil {
			return err
		}
	}
	if p.meta != nil {
		// Meta moved to this basis, so no reader trusts another basis again.
		basis, err := p.meta["basis"].AsString()
		if err != nil {
			return errors.New("graph: the Meta plan has no basis")
		}
		if err := nw.dropOtherBases(basis); err != nil {
			return err
		}
	}
	for _, cp := range p.collections {
		props := maps.Clone(cp.coverage)
		for _, name := range claimProps {
			props[name] = cp.props[name]
		}
		props["status"] = storage.StringValue(statusComplete)
		if _, err := nw.put(LabelCollection, cp.key, props); err != nil {
			return err
		}
	}
	if p.inputs != nil {
		if _, err := nw.put(LabelMeta, Key(LabelMeta, metaInputs), p.inputs); err != nil {
			return err
		}
	}
	return nil
}
