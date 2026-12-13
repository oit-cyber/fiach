package graph

import "github.com/dd0wney/graphdb/pkg/storage"

// visibleEdges returns the visible view of every edge of one type. It is a
// test helper: a query walks from a known node and never lists edges by type.
func (v *View) visibleEdges(edgeType string) ([]*storage.Edge, error) {
	var out []*storage.Edge
	for _, e := range v.s.gs.GetEdgesByTypeForTenant(v.s.tenant, edgeType) {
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
