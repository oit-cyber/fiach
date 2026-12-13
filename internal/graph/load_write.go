package graph

import (
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/dd0wney/graphdb/pkg/storage"
)

// upsertNode writes one node under the store's tenant. A property that the
// map omits keeps its stored value.
func (s *Store) upsertNode(label, key string, props map[string]storage.Value) (uint64, error) {
	p := maps.Clone(props)
	if p == nil {
		p = map[string]storage.Value{}
	}
	p[keyProperty] = storage.StringValue(key)
	n, _, err := s.gs.UpsertNodeForTenant(s.tenant, []string{label}, p, label, keyProperty)
	if err != nil {
		return 0, fmt.Errorf("graph: write %s node: %w", label, err)
	}
	return n.ID, nil
}

// openCollection writes the Collection node with status open. A Collection
// that the store holds keeps its seq. A new one takes the next number.
func (s *Store) openCollection(cp *collectionPlan) (uint64, error) {
	nodes, err := s.gs.GetNodesByLabelForTenant(s.tenant, LabelCollection)
	if err != nil {
		return 0, errors.New("graph: read collections")
	}
	seq, next := int64(0), int64(1)
	for _, n := range nodes {
		got, err := n.Properties["seq"].AsInt()
		if err != nil {
			return 0, errors.New("graph: a Collection node has no seq")
		}
		key, err := n.Properties[keyProperty].AsString()
		if err != nil {
			return 0, errors.New("graph: a Collection node has no key")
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
	return s.upsertNode(LabelCollection, cp.key, props)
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
		// The readable properties cover every part, open or not. A query
		// reads them through visibleEdges, which derives them again from the
		// complete collections.
		derived, err := deriveProps(parts, func(string) bool { return true })
		if err != nil {
			return err
		}
		maps.Copy(props, derived)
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

// write follows the import mode of hunter-killer.md: collections open, the
// data, the host coverage, then collections complete.
func (s *Store) write(p *plan) error {
	ids := map[nodeID]uint64{}
	for _, cp := range p.collections {
		id, err := s.openCollection(cp)
		if err != nil {
			return err
		}
		ids[nodeID{LabelCollection, cp.key}] = id
	}
	for _, n := range sortedNodeIDs(p.nodes) {
		id, err := s.upsertNode(n.label, n.key, p.nodes[n])
		if err != nil {
			return err
		}
		ids[n] = id
	}

	w := &edgeWriter{s: s, byFrom: map[uint64]map[edgeSlot]*storage.Edge{}}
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
	}

	if s.afterData != nil {
		if err := s.afterData(); err != nil {
			return err
		}
	}
	for _, cp := range p.collections {
		if _, err := s.upsertNode(cp.host.label, cp.host.key, cp.hostProps); err != nil {
			return err
		}
	}
	for _, cp := range p.collections {
		if _, err := s.upsertNode(LabelCollection, cp.key, map[string]storage.Value{"status": storage.StringValue(statusComplete)}); err != nil {
			return err
		}
	}
	return nil
}
