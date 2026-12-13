package graph

import (
	"cmp"
	"maps"

	"github.com/dd0wney/graphdb/pkg/storage"
)

// unknownZone is the zone of a peer that no inventory row and no zone prefix
// holds. The register may not use it as a zone ID.
const unknownZone = "unknown"

// nodeID names a node by label and natural key.
type nodeID struct{ label, key string }

func (a nodeID) compare(b nodeID) int {
	return cmp.Or(cmp.Compare(a.label, b.label), cmp.Compare(a.key, b.key))
}

// edgeID names an edge by type and end points. The store keeps one edge for
// each (from, to, type).
type edgeID struct {
	typ      string
	from, to nodeID
}

func (a edgeID) compare(b edgeID) int {
	return cmp.Or(cmp.Compare(a.typ, b.typ), a.from.compare(b.from), a.to.compare(b.to))
}

// edgeSpec is one edge to write. A plain edge has props only. A collection
// edge has parts, which hold the share of each collection of this load.
type edgeSpec struct {
	props map[string]storage.Value
	parts map[string]*edgePart
}

// collectionPlan is what the write step needs for one Collection node.
type collectionPlan struct {
	key   string
	props map[string]storage.Value // without status and seq
	host  nodeID
	// coverage and findings of this collection. They are written in the same
	// write that sets status complete, so they exist only on a complete
	// Collection.
	coverage map[string]storage.Value
}

// plan is everything that one load writes. Building it touches the store
// not at all.
type plan struct {
	nodes       map[nodeID]map[string]storage.Value
	edges       map[edgeID]*edgeSpec
	collections []*collectionPlan
	// stamps are the cve_* properties of the Software nodes that the CVE
	// pass checked, by Software key. Write puts them after every
	// AFFECTED_BY edge: a stamp says "checked", and a reader trusts it only
	// when the edges that go with it are in the store.
	stamps map[string]map[string]storage.Value
	// inputs are the input hashes of this load, for the Meta node of the
	// inputs. Write puts it last, so that it names the last load that ended.
	inputs map[string]storage.Value
	// meta is the CVE Meta node. Write puts it after every AFFECTED_BY edge:
	// a Software node counts as checked only when its cve_basis equals the
	// basis of Meta, so a stop before Meta trusts no new result.
	meta map[string]storage.Value
}

func newPlan() *plan {
	return &plan{
		nodes:  map[nodeID]map[string]storage.Value{},
		edges:  map[edgeID]*edgeSpec{},
		stamps: map[string]map[string]storage.Value{},
	}
}

// node adds a node, or adds props to a node that the plan already holds, and
// returns its ID.
func (p *plan) node(label, key string, props map[string]storage.Value) nodeID {
	id := nodeID{label, key}
	if cur, ok := p.nodes[id]; ok {
		maps.Copy(cur, props)
		return id
	}
	p.nodes[id] = maps.Clone(props)
	return id
}

func (p *plan) edge(typ string, from, to nodeID) *edgeSpec {
	id := edgeID{typ, from, to}
	es, ok := p.edges[id]
	if !ok {
		es = &edgeSpec{props: map[string]storage.Value{}}
		p.edges[id] = es
	}
	return es
}

// plainEdge adds an edge that no collection owns.
func (p *plan) plainEdge(typ string, from, to nodeID, props map[string]storage.Value) {
	maps.Copy(p.edge(typ, from, to).props, props)
}

// part returns the share of one collection in one edge.
func (p *plan) part(typ string, from, to nodeID, collection string) *edgePart {
	es := p.edge(typ, from, to)
	if es.parts == nil {
		es.parts = map[string]*edgePart{}
	}
	pt, ok := es.parts[collection]
	if !ok {
		pt = &edgePart{}
		es.parts[collection] = pt
	}
	return pt
}
