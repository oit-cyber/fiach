package graph

import (
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/dd0wney/graphdb/pkg/storage"

	"github.com/oit-cyber/fiach/internal/cve"
)

// cveInfo is the part of a matched CVE record that the queries need to build
// a remediation, without the bundle.
type cveInfo struct {
	solutions, workarounds, references []string
}

type productMatch struct {
	software string // Software key
	cve      string
	match    cve.Match
}

// addMatches matches every product against the bundle. It holds the matches
// in memory and adds them to the plan only after Each returns nil, because
// Each knows that the bytes are the verified bytes only at the end. A load
// with no bundle makes no match and no Meta node.
func (l *loader) addMatches() error {
	if l.in.Bundle == nil {
		return nil
	}
	keys := slices.Sorted(maps.Keys(l.products))
	products := make([]cve.Product, len(keys))
	for i, key := range keys {
		products[i] = l.products[key]
	}
	// The index leaves out the products that no entry of a record names, so
	// the work is not records times products. MatchRecord still decides.
	index := cve.NewProductIndex(products, l.in.Aliases)
	infos := map[string]cveInfo{}
	var matches []productMatch
	end, err := l.in.Bundle.Each(func(rec cve.Record) error {
		for _, i := range index.Candidates(rec) {
			key := keys[i]
			m, ok := cve.MatchRecord(rec, products[i], l.in.Aliases)
			if !ok {
				continue
			}
			matches = append(matches, productMatch{software: key, cve: rec.ID, match: m})
			infos[rec.ID] = cveInfo{
				solutions:   slices.Clone(rec.Solutions),
				workarounds: slices.Clone(rec.Workarounds),
				references:  slices.Clone(rec.References),
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("graph: read CVE bundle: %w", err)
	}

	for _, id := range slices.Sorted(maps.Keys(infos)) {
		info := infos[id]
		l.p.node(LabelVulnerability, Key(LabelVulnerability, id), map[string]storage.Value{
			"id":          storage.StringValue(id),
			"solutions":   mustList(nonNil(info.solutions)),
			"workarounds": mustList(nonNil(info.workarounds)),
			"references":  mustList(nonNil(info.references)),
		})
	}
	for _, m := range matches {
		from := nodeID{LabelSoftware, m.software}
		to := nodeID{LabelVulnerability, Key(LabelVulnerability, m.cve)}
		l.p.plainEdge(EdgeAffectedBy, from, to, map[string]storage.Value{
			"match":    storage.StringValue(m.match.Status),
			"rule":     storage.StringValue(m.match.Rule),
			"fixed_in": mustList(nonNil(m.match.FixedIn)),
		})
	}
	if end.End == "" {
		return errors.New("graph: the CVE bundle gave no end record")
	}
	l.p.node(LabelMeta, Key(LabelMeta, "cve"), map[string]storage.Value{
		"commit":   storage.StringValue(end.Commit),
		"date":     storage.StringValue(end.Date),
		"records":  storage.IntValue(int64(end.Records)),
		"unparsed": storage.IntValue(int64(end.Unparsed)),
	})
	l.sum.CVE = true
	l.sum.Vulnerabilities = len(infos)
	return nil
}

// nonNil makes an empty list encode as [] and not as null.
func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
