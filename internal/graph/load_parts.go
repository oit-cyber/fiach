package graph

import (
	"encoding/json/v2"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/dd0wney/graphdb/pkg/storage"

	"github.com/oit-cyber/fiach/internal/evidence"
)

const (
	// partsProp holds each collection's share of one edge, so that a rerun of
	// a zip replaces its share and never adds it twice, and so that a query
	// can leave out the share of a collection that is still open.
	partsProp = "parts"
	// maxEdgeRefs is the most evidence references that one edge keeps. The
	// total is kept in ref_count.
	maxEdgeRefs = 16
	// maxProcesses is the most process names that one service keeps.
	maxProcesses = 16
)

// derivedProps are the edge properties that deriveProps writes.
var derivedProps = []string{"services", "service_stats", "accounts", "logon_stats", "refs", "ref_count"}

// serviceStat is what one collection saw for one proto/port on a FLOWS_TO edge.
type serviceStat struct {
	Count     int       `json:"count"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	// Processes holds the owning process names, byte-exact, sorted.
	Processes []string `json:"processes,omitempty"`
}

// logonStat is what one collection saw for one account on a logon edge.
type logonStat struct {
	Count     int       `json:"count"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Types     []int     `json:"types"`
}

// edgePart is the share of one collection in one edge.
type edgePart struct {
	Services map[string]*serviceStat `json:"services,omitempty"`
	Logons   map[string]*logonStat   `json:"logons,omitempty"` // by Account key
	Refs     []evidence.Ref          `json:"refs,omitempty"`
	RefCount int                     `json:"ref_count"`
}

func (p *edgePart) addRef(r evidence.Ref) {
	p.RefCount++
	if len(p.Refs) < maxEdgeRefs {
		p.Refs = append(p.Refs, r)
	}
}

func (p *edgePart) service(svc string, at time.Time, process string) {
	if p.Services == nil {
		p.Services = map[string]*serviceStat{}
	}
	st, ok := p.Services[svc]
	if !ok {
		st = &serviceStat{FirstSeen: at, LastSeen: at}
		p.Services[svc] = st
	}
	st.Count++
	st.Processes = addSorted(st.Processes, process)
}

func (p *edgePart) logon(account string, at time.Time, logonType int) {
	if p.Logons == nil {
		p.Logons = map[string]*logonStat{}
	}
	st, ok := p.Logons[account]
	if !ok {
		st = &logonStat{FirstSeen: at, LastSeen: at}
		p.Logons[account] = st
	}
	st.Count++
	st.FirstSeen, st.LastSeen = earlier(st.FirstSeen, at), later(st.LastSeen, at)
	if i, found := slices.BinarySearch(st.Types, logonType); !found {
		st.Types = slices.Insert(st.Types, i, logonType)
	}
}

// addSorted adds s to a sorted set of at most maxProcesses names. An empty
// name means the owner was unknown, and adds nothing.
func addSorted(set []string, s string) []string {
	if s == "" {
		return set
	}
	i, found := slices.BinarySearch(set, s)
	if found || len(set) >= maxProcesses {
		return set
	}
	return slices.Insert(set, i, s)
}

func earlier(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// listValue stores v as deterministic JSON in a bytes value. The error never
// holds the value: it can hold hostile text.
func listValue(v any) (storage.Value, error) {
	b, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		return storage.Value{}, errors.New("graph: encode list property: the value is not valid JSON text")
	}
	return storage.BytesValue(b), nil
}

func decodeParts(v storage.Value) (map[string]*edgePart, error) {
	var parts map[string]*edgePart
	if err := json.Unmarshal(v.Data, &parts); err != nil {
		return nil, errors.New("graph: the stored parts property is not valid")
	}
	return parts, nil
}

type serviceView struct {
	Service   string    `json:"service"`
	Count     int       `json:"count"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Processes []string  `json:"processes,omitempty"`
}

type logonView struct {
	Account   string    `json:"account"`
	Count     int       `json:"count"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Types     []int     `json:"types"`
}

// deriveProps builds the readable properties of an edge from the parts whose
// collection key keep accepts: services and service_stats (FLOWS_TO),
// accounts and logon_stats (logon edges), refs and ref_count. Collections
// merge in key order, so the result does not depend on load order.
func deriveProps(parts map[string]*edgePart, keep func(collection string) bool) (map[string]storage.Value, error) {
	services := map[string]*serviceView{}
	logons := map[string]*logonView{}
	refs := []evidence.Ref{}
	refCount := 0
	for _, coll := range slices.Sorted(maps.Keys(parts)) {
		if !keep(coll) {
			continue
		}
		p := parts[coll]
		for svc, st := range p.Services {
			v, ok := services[svc]
			if !ok {
				v = &serviceView{Service: svc, FirstSeen: st.FirstSeen, LastSeen: st.LastSeen}
				services[svc] = v
			}
			v.Count += st.Count
			v.FirstSeen, v.LastSeen = earlier(v.FirstSeen, st.FirstSeen), later(v.LastSeen, st.LastSeen)
			for _, name := range st.Processes {
				v.Processes = addSorted(v.Processes, name)
			}
		}
		for acct, st := range p.Logons {
			v, ok := logons[acct]
			if !ok {
				v = &logonView{Account: acct, FirstSeen: st.FirstSeen, LastSeen: st.LastSeen}
				logons[acct] = v
			}
			v.Count += st.Count
			v.FirstSeen, v.LastSeen = earlier(v.FirstSeen, st.FirstSeen), later(v.LastSeen, st.LastSeen)
			for _, t := range st.Types {
				if i, found := slices.BinarySearch(v.Types, t); !found {
					v.Types = slices.Insert(v.Types, i, t)
				}
			}
		}
		refCount += p.RefCount
		for _, r := range p.Refs {
			if len(refs) < maxEdgeRefs {
				refs = append(refs, r)
			}
		}
	}

	out := map[string]storage.Value{"ref_count": storage.IntValue(int64(refCount))}
	set := func(name string, v any) error {
		val, err := listValue(v)
		if err != nil {
			return err
		}
		out[name] = val
		return nil
	}
	if err := set("refs", refs); err != nil {
		return nil, err
	}
	if len(services) > 0 {
		names := slices.Sorted(maps.Keys(services))
		stats := make([]*serviceView, len(names))
		for i, n := range names {
			stats[i] = services[n]
		}
		if err := errors.Join(set("services", names), set("service_stats", stats)); err != nil {
			return nil, err
		}
	}
	if len(logons) > 0 {
		names := slices.Sorted(maps.Keys(logons))
		stats := make([]*logonView, len(names))
		for i, n := range names {
			stats[i] = logons[n]
		}
		if err := errors.Join(set("accounts", names), set("logon_stats", stats)); err != nil {
			return nil, err
		}
	}
	return out, nil
}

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

// visibleEdges returns the edges of one type that a query may use. An edge
// that a collection supplied counts only through its complete collections,
// and its readable properties are derived from those parts alone, so an open
// collection (a load that stopped before it finished) leaves no trace. An
// edge with no parts, such as IN_ZONE, is always visible.
func (s *Store) visibleEdges(edgeType string) ([]*storage.Edge, error) {
	done, err := s.completeCollections()
	if err != nil {
		return nil, err
	}
	var out []*storage.Edge
	for _, e := range s.gs.GetEdgesByTypeForTenant(s.tenant, edgeType) {
		raw, hasParts := e.Properties[partsProp]
		if !hasParts {
			out = append(out, e)
			continue
		}
		parts, err := decodeParts(raw)
		if err != nil {
			return nil, err
		}
		visible := false
		for coll := range parts {
			visible = visible || done[coll]
		}
		if !visible {
			continue
		}
		derived, err := deriveProps(parts, func(coll string) bool { return done[coll] })
		if err != nil {
			return nil, err
		}
		clone := *e
		clone.Properties = maps.Clone(e.Properties)
		for _, name := range derivedProps {
			delete(clone.Properties, name)
		}
		maps.Copy(clone.Properties, derived)
		out = append(out, &clone)
	}
	return out, nil
}
