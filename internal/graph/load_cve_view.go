package graph

import (
	"cmp"
	"encoding/json/v2"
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
	// NotChecked says why the CVE data could not check the product, for
	// example "not checked: no vendor" for a Linux package with no alias
	// row. It is set only when Checked is false for that reason.
	NotChecked string
	// Commit and Date name the bundle of the result.
	Commit, Date string
	// Matches are the AFFECTED_BY edges that the same bundle wrote, sorted by CVE ID.
	Matches []CVEMatch
}

// CVEResultOf returns the CVE result of a Software node that Task 11 may
// report. A Software node is trusted as checked only when its cve_basis
// equals the basis of the Meta node, and an AFFECTED_BY edge is trusted only
// when it holds a match for that basis. A Meta node that another matcher
// version wrote is no CVE pass, and every result is then not checked. The basis covers the bundle file bytes,
// the alias file bytes and the matcher version. Anything else is stale: an older
// basis wrote it, or a load stopped before it wrote Meta. Stale edges stay
// in the store and are never read.
func (v *View) CVEResultOf(software uint64) (CVEResult, error) {
	if err := v.fresh(); err != nil {
		return CVEResult{}, err
	}
	meta := v.meta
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
	sw, err := v.s.gs.GetNodeForTenant(software, v.s.tenant)
	if err != nil {
		return CVEResult{}, errors.New("graph: read a Software node")
	}
	if got, err := sw.Properties["cve_basis"].AsString(); err != nil || got != basis {
		return CVEResult{}, nil
	}
	// The basis checked the product and found that no record can name it.
	if reason := propString(sw.Properties, "cve_unchecked"); reason != "" {
		return CVEResult{NotChecked: "not checked: " + reason}, nil
	}
	date, err := meta.Properties["date"].AsString()
	if err != nil {
		return CVEResult{}, errors.New("graph: the Meta node has no date")
	}
	res := CVEResult{Checked: true, Commit: commit, Date: date}
	edges, err := v.s.gs.GetOutgoingEdgesForTenant(software, v.s.tenant)
	if err != nil {
		return CVEResult{}, errors.New("graph: read edges")
	}
	for _, e := range edges {
		if e.Type != EdgeAffectedBy {
			continue
		}
		// An edge is trusted only if it holds a match for the basis of Meta.
		if _, ok := e.Properties[matchProp(basis)]; !ok {
			continue
		}
		m, err := v.s.cveMatch(e, basis)
		if err != nil {
			return CVEResult{}, err
		}
		res.Matches = append(res.Matches, m)
	}
	slices.SortFunc(res.Matches, func(a, b CVEMatch) int { return cmp.Compare(a.CVE, b.CVE) })
	return res, nil
}

func (s *Store) cveMatch(e *storage.Edge, basis string) (CVEMatch, error) {
	bad := errors.New("graph: an AFFECTED_BY edge or its Vulnerability node has a bad property")
	v, err := s.gs.GetNodeForTenant(e.ToNodeID, s.tenant)
	if err != nil {
		return CVEMatch{}, bad
	}
	var m CVEMatch
	if m.CVE, err = v.Properties["id"].AsString(); err != nil {
		return CVEMatch{}, bad
	}
	var hit cveHit
	var text cveText
	if err := json.Unmarshal(e.Properties[matchProp(basis)].Data, &hit); err != nil {
		return CVEMatch{}, bad
	}
	// The edge is trusted, and the text of the same basis was written before
	// it. Missing text is a broken store, not an empty text.
	if err := json.Unmarshal(v.Properties[textProp(basis)].Data, &text); err != nil {
		return CVEMatch{}, bad
	}
	m.Status, m.Rule, m.FixedIn = hit.Match, hit.Rule, hit.FixedIn
	m.Solutions, m.Workarounds, m.References = text.Solutions, text.Workarounds, text.References
	return m, nil
}
