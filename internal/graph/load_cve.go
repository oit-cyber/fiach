package graph

import (
	"crypto/sha256"
	"encoding/hex"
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

// addStoredProducts adds the Software that the store holds and that a
// complete Collection installed, so that a load with a bundle checks them
// again. An INSTALLED edge with no parts is the inventory firmware: the
// inventory of this load already supplies it.
func (l *loader) addStoredProducts(s *Store) error {
	done, err := s.completeCollections()
	if err != nil {
		return err
	}
	seen := map[uint64]bool{}
	for _, e := range s.gs.GetEdgesByTypeForTenant(s.tenant, EdgeInstalled) {
		raw, hasParts := e.Properties[partsProp]
		if !hasParts || seen[e.ToNodeID] {
			continue
		}
		parts, err := decodeParts(raw)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(slices.Collect(maps.Keys(parts)), func(c string) bool { return done[c] }) {
			continue
		}
		seen[e.ToNodeID] = true
		n, err := s.gs.GetNodeForTenant(e.ToNodeID, s.tenant)
		if err != nil {
			return errors.New("graph: read a Software node")
		}
		var p cve.Product
		var key string
		for name, dst := range map[string]*string{keyProperty: &key, "source": &p.Source, "vendor": &p.Vendor, "name": &p.Name, "version": &p.Version} {
			if *dst, err = n.Properties[name].AsString(); err != nil {
				return errors.New("graph: a Software node has a bad property")
			}
		}
		l.products[key] = p
	}
	return nil
}

// addMatches matches every product against the bundle: the products of this
// load and the stored software of the complete Collections. It holds the
// matches in memory and adds them to the plan only after Each returns nil,
// because Each knows that the bytes are the verified bytes only at the end.
// Each checked Software node and each AFFECTED_BY edge carries the basis of
// the check (see cveBasis), and the Meta node comes last (see plan.meta), so
// that a reader trusts a result only when the basis of the Software equals
// the basis of Meta. A load with no bundle makes no match and writes no Meta node.
func (l *loader) addMatches(s *Store) error {
	if l.in.Bundle == nil {
		return nil
	}
	if err := l.addStoredProducts(s); err != nil {
		return err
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
			m, ok := cve.MatchRecord(rec, products[i], l.in.Aliases)
			if !ok {
				continue
			}
			matches = append(matches, productMatch{software: keys[i], cve: rec.ID, match: m})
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
	if end.End == "" || end.Commit == "" {
		return errors.New("graph: the CVE bundle gave no end record or no commit")
	}
	commit := storage.StringValue(end.Commit)
	basis := storage.StringValue(cveBasis(end.Commit, l.in.AliasesSHA256))

	for _, id := range slices.Sorted(maps.Keys(infos)) {
		info := infos[id]
		l.p.node(LabelVulnerability, Key(LabelVulnerability, id), map[string]storage.Value{
			"id":          storage.StringValue(id),
			"solutions":   mustList(nonNil(info.solutions)),
			"workarounds": mustList(nonNil(info.workarounds)),
			"references":  mustList(nonNil(info.references)),
		})
	}
	for _, key := range keys {
		// The node is in the plan so that its AFFECTED_BY edges find it. A
		// stored node has no property to change here: the stamp comes later.
		l.p.node(LabelSoftware, key, nil)
		l.p.stamps[key] = map[string]storage.Value{"cve_basis": basis}
	}
	for _, m := range matches {
		from := nodeID{LabelSoftware, m.software}
		to := nodeID{LabelVulnerability, Key(LabelVulnerability, m.cve)}
		l.p.plainEdge(EdgeAffectedBy, from, to, map[string]storage.Value{
			"match":     storage.StringValue(m.match.Status),
			"rule":      storage.StringValue(m.match.Rule),
			"fixed_in":  mustList(nonNil(m.match.FixedIn)),
			"cve_id":    storage.StringValue(m.cve),
			"cve_basis": basis,
		})
	}
	l.p.meta = map[string]storage.Value{
		"basis":    basis,
		"commit":   commit,
		"date":     storage.StringValue(end.Date),
		"records":  storage.IntValue(int64(end.Records)),
		"unparsed": storage.IntValue(int64(end.Unparsed)),
	}
	l.sum.CVE = true
	l.sum.Vulnerabilities = len(infos)
	return nil
}

// cveBasis is the key that a stored CVE result is trusted by: the hex SHA-256
// of the bundle commit, the SHA-256 of the alias file and the matcher version,
// each followed by 0x1f except the last. A new bundle, a new alias table or a
// new matcher gives a new basis, so an older match is never read as current.
func cveBasis(commit, aliasesSHA string) string {
	sum := sha256.Sum256([]byte(commit + "\x1f" + aliasesSHA + "\x1f" + cve.MatcherVersion))
	return hex.EncodeToString(sum[:])
}

// nonNil makes an empty list encode as [] and not as null.
func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
