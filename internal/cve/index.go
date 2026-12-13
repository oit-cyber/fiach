package cve

import "slices"

// ProductIndex finds the products that a record can match, so a caller does
// not call MatchRecord for every pair of record and product. It keys the
// products by the same values that MatchRecord compares: the normalised
// (vendor, name), the normalised alias target, and the CPE (part, vendor,
// product). A product that MatchRecord matches is always a candidate. A
// candidate is not always a match: MatchRecord still decides the version.
type ProductIndex struct {
	byName  map[nameKey][]int
	byAlias map[nameKey][]int
	byCPE   map[cpeName][]int
}

type nameKey struct{ vendor, name string }

// NewProductIndex indexes products by position. The aliases must be the ones
// that the caller passes to MatchRecord.
func NewProductIndex(products []Product, a *Aliases) *ProductIndex {
	ix := &ProductIndex{
		byName:  map[nameKey][]int{},
		byAlias: map[nameKey][]int{},
		byCPE:   map[cpeName][]int{},
	}
	for i, p := range products {
		if v, n := normalise(p.Vendor), normalise(p.Name); usableName(v) && usableName(n) {
			ix.byName[nameKey{v, n}] = append(ix.byName[nameKey{v, n}], i)
		}
		if v, n, ok := a.Lookup(p.Source, p.Vendor, p.Name); ok {
			if v, n = normalise(v), normalise(n); usableName(v) && usableName(n) {
				ix.byAlias[nameKey{v, n}] = append(ix.byAlias[nameKey{v, n}], i)
			}
		}
		for _, c := range p.CPEs {
			if cpe, ok := parseCPE(c); ok && !slices.Contains(ix.byCPE[cpe], i) {
				ix.byCPE[cpe] = append(ix.byCPE[cpe], i)
			}
		}
	}
	return ix
}

// Candidates returns the positions of the products that an entry of rec
// names by name, by alias or by CPE, sorted and without repeats.
func (ix *ProductIndex) Candidates(rec Record) []int {
	var out []int
	for _, e := range rec.Affected {
		k := nameKey{normalise(e.Vendor), normalise(e.Product)}
		out = append(out, ix.byName[k]...)
		out = append(out, ix.byAlias[k]...)
		for _, c := range e.CPEs {
			if cpe, ok := parseCPE(c); ok {
				out = append(out, ix.byCPE[cpe]...)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
