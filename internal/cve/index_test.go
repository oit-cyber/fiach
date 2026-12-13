package cve

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// indexAliases maps collected names to the names that the records use.
func indexAliases(t *testing.T) *Aliases {
	t.Helper()
	a, err := LoadAliases(strings.NewReader("source,publisher,name,cve_vendor,cve_product\n" +
		"windows.programs,Acme Corp,Acme Suite,acme,suite\n" +
		"windows.programs,Acme Corp,Acme Void,n/a,void\n"))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// indexSet is a synthetic product list and record list. It holds products
// that each of the three rules match, and decoys that a rule must not match.
func indexSet() ([]Product, []Record) {
	versions := []Version{{Version: "1.0", Status: "affected", LessThan: "9.0", VersionType: "semver"}}
	products := []Product{
		{Source: "windows.programs", Vendor: "Example Software", Name: "Example Editor", Version: "2.0"},                                             // name
		{Source: "windows.programs", Vendor: "  EXAMPLE software ", Name: "example EDITOR", Version: "3.0"},                                          // name, case and space
		{Source: "windows.programs", Vendor: "Acme Corp", Name: "Acme Suite", Version: "2.0"},                                                        // alias
		{Source: "windows.programs", Vendor: "Acme Corp", Name: "Acme Void", Version: "2.0"},                                                         // alias with an unusable side
		{Source: "inventory", Vendor: "Nobody", Name: "Nothing", Version: "2.0", CPEs: []string{"cpe:2.3:a:Cpe_Vendor:Cpe_Product:1:*:*:*:*:*:*:*"}}, // cpe
		{Source: "inventory", Vendor: "Nobody", Name: "Malformed", Version: "2.0", CPEs: []string{"cpe:2.3:a:v:p", "cpe:2.3:a:*:*:*:*:*:*:*:*:*:*"}},
		{Source: "inventory", Vendor: "", Name: "", Version: "2.0"},
		{Source: "inventory", Vendor: "n/a", Name: "n/a", Version: "2.0"},
		{Source: "windows.programs", Vendor: "Decoy", Name: "Example Editor", Version: "2.0"}, // name hit on one side only
	}
	records := []Record{
		{ID: "CVE-2099-1", Affected: []Affected{{Source: "cna", Vendor: "example software", Product: "example editor", Versions: versions}}},
		{ID: "CVE-2099-2", Affected: []Affected{{Source: "cna", Vendor: "ACME", Product: "Suite", Versions: versions}}},
		{ID: "CVE-2099-3", Affected: []Affected{{Source: "cna", Vendor: "other", Product: "other", CPEs: []string{"cpe:2.3:a:cpe_vendor:cpe_product:*:*:*:*:*:*:*:*"}, Versions: versions}}},
		{ID: "CVE-2099-4", Affected: []Affected{{Source: "cna", Vendor: "n/a", Product: "void", Versions: versions}}},
		{ID: "CVE-2099-5", Affected: []Affected{{Source: "cna", Vendor: "", Product: "", Versions: versions}, {Source: "cna", Vendor: "n/a", Product: "n/a", Versions: versions}}},
		{ID: "CVE-2099-6", Affected: []Affected{{Source: "cna", Vendor: "p", Product: "v", CPEs: []string{"cpe:2.3:a:v:p", "cpe:2.3:a:*:*:*:*:*:*:*:*:*:*"}, DefaultStatus: "affected"}}},
		{ID: "CVE-2099-7", Affected: []Affected{{Source: "cna", Vendor: "unrelated", Product: "thing", Versions: versions}}},
		{ID: "CVE-2099-8", Affected: []Affected{
			{Source: "cna", Vendor: "unrelated", Product: "thing", Versions: versions},
			{Source: "cna", Vendor: "example software", Product: "example editor", Versions: versions},
			{Source: "cna", Vendor: "acme", Product: "suite", Versions: versions},
		}},
	}
	return products, records
}

type hit struct {
	rec, prod int
	m         Match
}

func TestProductIndex_FindsEveryMatchOfTheCrossProduct(t *testing.T) {
	aliases := indexAliases(t)
	products, records := indexSet()

	var full []hit
	for ri, r := range records {
		for pi, p := range products {
			if m, ok := MatchRecord(r, p, aliases); ok {
				full = append(full, hit{ri, pi, m})
			}
		}
	}
	rules := map[string]bool{}
	for _, h := range full {
		rules[h.m.Rule] = true
	}
	for _, r := range []string{RuleCPE, RuleAlias, RuleName} {
		if !rules[r] {
			t.Fatalf("the synthetic set has no %s match, so the test does not cover that rule", r)
		}
	}

	ix := NewProductIndex(products, aliases)
	var got []hit
	candidates := 0
	for ri, r := range records {
		for _, pi := range ix.Candidates(r) {
			candidates++
			if m, ok := MatchRecord(r, products[pi], aliases); ok {
				got = append(got, hit{ri, pi, m})
			}
		}
	}
	if fmt.Sprint(got) != fmt.Sprint(full) {
		t.Errorf("indexed matches differ from the cross product\n got %v\nwant %v", got, full)
	}
	// Positive control: the index narrows the work. It is not the cross product.
	if all := len(records) * len(products); candidates >= all {
		t.Errorf("candidates = %d, want fewer than the %d pairs of the cross product", candidates, all)
	}
}

func TestProductIndex_CandidatesAreSortedAndUnique(t *testing.T) {
	products, records := indexSet()
	ix := NewProductIndex(products, indexAliases(t))
	// The last record names the same products through two entries.
	got := ix.Candidates(records[7])
	if !slices.IsSorted(got) || len(slices.Compact(slices.Clone(got))) != len(got) || len(got) < 2 {
		t.Errorf("candidates = %v", got)
	}
}
