package graph

import (
	"cmp"
	"errors"
	"slices"

	"github.com/dd0wney/graphdb/pkg/storage"
)

// CVEMatch is one CVE that a bundle lists for a Software node, with the
// remediation text that the Vulnerability node stores.
type CVEMatch struct {
	CVE string
	// Status is "affected" or "possible", and Rule is "cpe", "alias" or
	// "name" (see package cve).
	Status, Rule string
	FixedIn      []string
	Solutions    []string
	Workarounds  []string
	References   []string
}

// CVEResult is what the CVE data says about one Software node.
type CVEResult struct {
	// Checked is true only when the basis that Meta names (bundle, alias
	// table and matcher) checked this Software node. A false Checked means "not checked against the CVE
	// data", never "no CVE is listed": the other fields are then empty.
	Checked bool
	// Commit and Date name the bundle of the result.
	Commit, Date string
	// Matches are the AFFECTED_BY edges that the same bundle wrote, sorted by CVE ID.
	Matches []CVEMatch
}

// CVEResultOf returns the CVE result of a Software node that Task 11 may
// report. A Software node is trusted as checked only when its cve_basis
// equals the basis of the Meta node, and an AFFECTED_BY edge is trusted only
// when its own cve_basis equals it too. The basis covers the bundle commit,
// the alias file and the matcher version. Anything else is stale: an older
// basis wrote it, or a load stopped before it wrote Meta. Stale edges stay
// in the store and are never read.
func (s *Store) CVEResultOf(software uint64) (CVEResult, error) {
	metas, err := s.gs.GetNodesByLabelForTenant(s.tenant, LabelMeta)
	if err != nil {
		return CVEResult{}, errors.New("graph: read the Meta node")
	}
	var meta *storage.Node
	for _, m := range metas {
		if key, err := m.Properties[keyProperty].AsString(); err == nil && key == Key(LabelMeta, "cve") {
			meta = m
		}
	}
	if meta == nil {
		return CVEResult{}, nil
	}
	basis, err := meta.Properties["basis"].AsString()
	if err != nil || basis == "" {
		return CVEResult{}, errors.New("graph: the Meta node has no basis")
	}
	commit, err := meta.Properties["commit"].AsString()
	if err != nil || commit == "" {
		return CVEResult{}, errors.New("graph: the Meta node has no commit")
	}
	sw, err := s.gs.GetNodeForTenant(software, s.tenant)
	if err != nil {
		return CVEResult{}, errors.New("graph: read a Software node")
	}
	if got, err := sw.Properties["cve_basis"].AsString(); err != nil || got != basis {
		return CVEResult{}, nil
	}
	date, err := meta.Properties["date"].AsString()
	if err != nil {
		return CVEResult{}, errors.New("graph: the Meta node has no date")
	}
	res := CVEResult{Checked: true, Commit: commit, Date: date}
	edges, err := s.gs.GetOutgoingEdgesForTenant(software, s.tenant)
	if err != nil {
		return CVEResult{}, errors.New("graph: read edges")
	}
	for _, e := range edges {
		if e.Type != EdgeAffectedBy {
			continue
		}
		if got, err := e.Properties["cve_basis"].AsString(); err != nil || got != basis {
			continue
		}
		m, err := s.cveMatch(e)
		if err != nil {
			return CVEResult{}, err
		}
		res.Matches = append(res.Matches, m)
	}
	slices.SortFunc(res.Matches, func(a, b CVEMatch) int { return cmp.Compare(a.CVE, b.CVE) })
	return res, nil
}

func (s *Store) cveMatch(e *storage.Edge) (CVEMatch, error) {
	bad := errors.New("graph: an AFFECTED_BY edge or its Vulnerability node has a bad property")
	v, err := s.gs.GetNodeForTenant(e.ToNodeID, s.tenant)
	if err != nil {
		return CVEMatch{}, bad
	}
	var m CVEMatch
	for _, f := range []struct {
		props map[string]storage.Value
		name  string
		dst   *string
	}{
		{v.Properties, "id", &m.CVE}, {e.Properties, "match", &m.Status}, {e.Properties, "rule", &m.Rule},
	} {
		if *f.dst, err = f.props[f.name].AsString(); err != nil {
			return CVEMatch{}, bad
		}
	}
	for _, f := range []struct {
		props map[string]storage.Value
		name  string
		dst   *[]string
	}{
		{e.Properties, "fixed_in", &m.FixedIn}, {v.Properties, "solutions", &m.Solutions},
		{v.Properties, "workarounds", &m.Workarounds}, {v.Properties, "references", &m.References},
	} {
		if *f.dst, err = decodeStrings(f.props[f.name]); err != nil {
			return CVEMatch{}, bad
		}
	}
	return m, nil
}
