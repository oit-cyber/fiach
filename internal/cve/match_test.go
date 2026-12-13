package cve

import (
	"slices"
	"strings"
	"testing"
)

func affectedRange(vt, start, lt, lte string, changes ...Change) Affected {
	return Affected{
		Source: "cna", Vendor: "Example Controls", Product: "exampleplc",
		Versions: []Version{{Version: start, Status: "affected", LessThan: lt, LessThanOrEqual: lte, VersionType: vt, Changes: changes}},
	}
}

func rec(a ...Affected) Record { return Record{ID: "CVE-2099-0001", Affected: a} }

func prod(version string) Product {
	return Product{Source: "software", Vendor: "Example Controls", Name: "exampleplc", Version: version}
}

func TestMatch_CPEFirst(t *testing.T) {
	r := rec(Affected{
		Source: "cna", Vendor: "Other Vendor", Product: "otherthing",
		CPEs:     []string{"cpe:2.3:a:Example_Controls:ExamplePLC:*:*:*:*:*:*:*:*"},
		Versions: []Version{{Version: "1.0", Status: "affected", LessThan: "2.0", VersionType: "semver"}},
	})
	p := Product{Vendor: "Nobody", Name: "nothing", Version: "1.5", CPEs: []string{"cpe:2.3:a:example_controls:exampleplc:9.9:*:*:*:*:*:*:*"}}
	m, ok := MatchRecord(r, p, nil)
	if !ok || m.Rule != "cpe" || m.Status != "affected" || m.CVE != "CVE-2099-0001" {
		t.Fatalf("got %+v ok=%v", m, ok)
	}
}

func TestMatch_MalformedCPENeverMatches(t *testing.T) {
	r := rec(Affected{Source: "cna", Vendor: "x", Product: "y", CPEs: []string{"cpe:2.3:a:v:p", "junk", "cpe:2.3:a:*:*:*:*:*:*:*:*:*:*"}, DefaultStatus: "affected"})
	for _, c := range []string{"cpe:2.3:a:v:p", "junk", "", "cpe:2.3:a:*:*:*:*:*:*:*:*:*:*", "cpe:2.3:z:v:p:1:*:*:*:*:*:*:*"} {
		if _, ok := MatchRecord(r, Product{Version: "1", CPEs: []string{c}}, nil); ok {
			t.Fatalf("cpe %q matched", c)
		}
	}
}

func TestMatch_AliasTable(t *testing.T) {
	a, err := LoadAliases(stringsReader("source,publisher,name,cve_vendor,cve_product\nsoftware, Acme Ltd ,Acme PLC Studio,Example Controls,exampleplc\n"))
	if err != nil {
		t.Fatal(err)
	}
	r := rec(affectedRange("semver", "1.2.0", "1.4.0", ""))
	p := Product{Source: "SOFTWARE", Vendor: "acme ltd", Name: "ACME PLC STUDIO ", Version: "1.3.9"}
	m, ok := MatchRecord(r, p, a)
	if !ok || m.Rule != "alias" || m.Status != "affected" {
		t.Fatalf("got %+v ok=%v", m, ok)
	}
	// Positive control: the same product without the table does not match.
	if _, ok := MatchRecord(r, p, nil); ok {
		t.Fatal("matched without alias table")
	}
}

func TestMatch_ExactNormalisedName(t *testing.T) {
	r := rec(affectedRange("semver", "1.2.0", "1.4.0", ""))
	p := Product{Vendor: "  EXAMPLE controls ", Name: " ExamplePLC", Version: "1.3.9"}
	m, ok := MatchRecord(r, p, nil)
	if !ok || m.Rule != "name" {
		t.Fatalf("got %+v ok=%v", m, ok)
	}
}

func TestMatch_NoProductMatchIsNotListed(t *testing.T) {
	r := rec(affectedRange("semver", "1.2.0", "1.4.0", ""))
	for _, p := range []Product{
		{Vendor: "Example Controls", Name: "other", Version: "1.3.0"},
		{Vendor: "Other", Name: "exampleplc", Version: "1.3.0"},
		{Vendor: "", Name: "", Version: "1.3.0"},
	} {
		if _, ok := MatchRecord(r, p, nil); ok {
			t.Fatalf("matched %+v", p)
		}
	}
	// n/a and empty never match, even when both sides hold them.
	na := rec(Affected{Source: "cna", Vendor: "n/a", Product: "n/a", DefaultStatus: "affected"})
	if _, ok := MatchRecord(na, Product{Vendor: "n/a", Name: "n/a", Version: "1"}, nil); ok {
		t.Fatal("n/a matched")
	}
	empty := rec(Affected{Source: "cna", DefaultStatus: "affected"})
	if _, ok := MatchRecord(empty, Product{Version: "1"}, nil); ok {
		t.Fatal("empty matched")
	}
}

func TestMatch_Ranges(t *testing.T) {
	for _, vt := range []string{"semver", "custom", ""} {
		lt := rec(affectedRange(vt, "1.2.0", "1.4.0", ""))
		if m, ok := MatchRecord(lt, prod("1.3.9"), nil); !ok || m.Status != "affected" {
			t.Fatalf("%s lt 1.3.9: %+v %v", vt, m, ok)
		}
		if m, ok := MatchRecord(lt, prod("1.4.0"), nil); ok {
			t.Fatalf("%s lt 1.4.0 matched: %+v", vt, m)
		}
		if _, ok := MatchRecord(lt, prod("1.1.9"), nil); ok {
			t.Fatalf("%s below start matched", vt)
		}
		if _, ok := MatchRecord(lt, prod("1.2"), nil); !ok {
			t.Fatalf("%s start bound padded with zero must match", vt)
		}
		lte := rec(affectedRange(vt, "1.2.0", "", "1.4.0"))
		if _, ok := MatchRecord(lte, prod("1.4.0"), nil); !ok {
			t.Fatalf("%s lte bound excluded", vt)
		}
		if _, ok := MatchRecord(lte, prod("1.4.1"), nil); ok {
			t.Fatalf("%s lte above matched", vt)
		}
	}
}

func TestMatch_ChangesApplyInOrder(t *testing.T) {
	r := rec(affectedRange("semver", "1.2.0", "1.8.0", "",
		Change{At: "1.3.5", Status: "unaffected"},
		Change{At: "1.6.0", Status: "affected"}))
	cases := map[string]bool{"1.3.4": true, "1.3.5": false, "1.5.9": false, "1.6.0": true, "1.7.0": true}
	for v, want := range cases {
		_, ok := MatchRecord(r, prod(v), nil)
		if ok != want {
			t.Fatalf("v=%s ok=%v want %v", v, ok, want)
		}
	}
}

func TestMatch_UnaffectedExactAndAffectedExact(t *testing.T) {
	ex := Affected{Source: "cna", Vendor: "Example Controls", Product: "exampleplc", DefaultStatus: "affected",
		Versions: []Version{{Version: "2.0", Status: "unaffected", VersionType: "semver"}}}
	if _, ok := MatchRecord(rec(ex), prod("2.0.0"), nil); ok {
		t.Fatal("unaffected exact still matched")
	}
	if m, ok := MatchRecord(rec(ex), prod("2.1"), nil); !ok || m.Status != "affected" {
		t.Fatalf("default affected missing: %+v %v", m, ok)
	}
	ae := Affected{Source: "cna", Vendor: "Example Controls", Product: "exampleplc",
		Versions: []Version{{Version: "3.1", Status: "affected", VersionType: "custom"}}}
	if m, ok := MatchRecord(rec(ae), prod("3.1"), nil); !ok || m.Status != "affected" {
		t.Fatalf("exact affected: %+v %v", m, ok)
	}
	if _, ok := MatchRecord(rec(ae), prod("3.2"), nil); ok {
		t.Fatal("exact affected matched another version")
	}
}

func TestMatch_UncomparableVersionIsPossible(t *testing.T) {
	good := affectedRange("custom", "1.2.0", "1.4.0", "")
	cases := []struct {
		name string
		a    Affected
		v    string
	}{
		{"prerelease custom", good, "1.2.3-beta"},
		{"free text", good, "2019 R2"},
		{"empty version", good, ""},
		{"placeholder star", affectedRange("semver", "*", "1.4.0", ""), "1.3.0"},
		{"placeholder n/a", affectedRange("semver", "n/a", "1.4.0", ""), "1.3.0"},
		{"unknown versionType", affectedRange("git", "1.2.0", "1.4.0", ""), "1.3.0"},
		{"uncomparable bound", affectedRange("custom", "1.2.0", "2019 R3", ""), "1.3.0"},
		// A default-affected entry with an exact unaffected version that
		// cannot be compared: the installed version may be the unaffected one.
		{"default affected, uncomparable unaffected", defaultAffectedExcept("semver", "2.0"), "2.0 R2"},
		{"default affected, placeholder unaffected", defaultAffectedExcept("semver", "*"), "2.0.0"},
		{"default affected, unknown versionType", defaultAffectedExcept("git", "2.0"), "2.0"},
	}
	for _, c := range cases {
		m, ok := MatchRecord(rec(c.a), prod(c.v), nil)
		if !ok || m.Status != "possible" {
			t.Errorf("%s: got %+v ok=%v", c.name, m, ok)
		}
	}
	// Positive control: a clean version in the same range is affected.
	if m, _ := MatchRecord(rec(good), prod("1.3.0"), nil); m.Status != "affected" {
		t.Fatalf("control: %+v", m)
	}
	// Positive controls for the default: a comparable other version is
	// affected, the unaffected version itself is not listed, and a default
	// that is not affected lists nothing for an uncomparable version.
	if m, _ := MatchRecord(rec(defaultAffectedExcept("semver", "2.0")), prod("1.0"), nil); m.Status != "affected" {
		t.Errorf("control: other version = %+v, want affected", m)
	}
	if _, ok := MatchRecord(rec(defaultAffectedExcept("semver", "2.0")), prod("2.0"), nil); ok {
		t.Error("control: the unaffected version is listed")
	}
	notDefault := defaultAffectedExcept("semver", "2.0")
	notDefault.DefaultStatus = "unaffected"
	if _, ok := MatchRecord(rec(notDefault), prod("2.0 R2"), nil); ok {
		t.Error("control: a default that is not affected lists an uncomparable version")
	}
}

// defaultAffectedExcept is an entry whose default status is affected, with
// one exact unaffected version.
func defaultAffectedExcept(vt, version string) Affected {
	return Affected{
		Source: "cna", Vendor: "Example Controls", Product: "exampleplc", DefaultStatus: "affected",
		Versions: []Version{{Version: version, Status: "unaffected", VersionType: vt}},
	}
}

func TestMatch_StartZeroMeansLowest(t *testing.T) {
	r := rec(affectedRange("semver", "0", "1.4.0", ""))
	if m, ok := MatchRecord(r, prod("1.3.9"), nil); !ok || m.Status != "affected" {
		t.Fatalf("1.3.9: %+v %v", m, ok)
	}
	if m, ok := MatchRecord(r, prod("1.4.0"), nil); ok {
		t.Fatalf("1.4.0 matched: %+v", m)
	}
}

func TestMatch_UnclearChangeStatusNeverClears(t *testing.T) {
	for _, st := range []string{"unknown", "invented", ""} {
		r := rec(affectedRange("semver", "1.0.0", "2.0.0", "", Change{At: "1.5.0", Status: st}))
		m, ok := MatchRecord(r, prod("1.6.0"), nil)
		if !ok || m.Status != "possible" {
			t.Errorf("status %q: %+v %v", st, m, ok)
		}
	}
	// Positive control: "unaffected" does clear.
	r := rec(affectedRange("semver", "1.0.0", "2.0.0", "", Change{At: "1.5.0", Status: "unaffected"}))
	if _, ok := MatchRecord(r, prod("1.6.0"), nil); ok {
		t.Fatal("unaffected change did not clear")
	}
}

func TestMatch_ChangesSortedByVersion(t *testing.T) {
	// Listed out of order: 1.6.0 affected comes first, 1.3.5 unaffected last.
	r := rec(affectedRange("semver", "1.2.0", "1.8.0", "",
		Change{At: "1.6.0", Status: "affected"},
		Change{At: "1.3.5", Status: "unaffected"}))
	cases := map[string]bool{"1.3.4": true, "1.4.0": false, "1.6.0": true}
	for v, want := range cases {
		if _, ok := MatchRecord(r, prod(v), nil); ok != want {
			t.Errorf("v=%s ok=%v want %v", v, ok, want)
		}
	}
	bad := rec(affectedRange("semver", "1.2.0", "1.8.0", "", Change{At: "R2", Status: "unaffected"}))
	if m, ok := MatchRecord(bad, prod("1.3.0"), nil); !ok || m.Status != "possible" {
		t.Fatalf("uncomparable At: %+v %v", m, ok)
	}
}

func TestMatch_UnaffectedRangeBeatsDefault(t *testing.T) {
	a := Affected{Source: "cna", Vendor: "Example Controls", Product: "exampleplc", DefaultStatus: "affected",
		Versions: []Version{{Version: "2.0", Status: "unaffected", LessThan: "3.0", VersionType: "semver"}}}
	if m, ok := MatchRecord(rec(a), prod("2.5"), nil); ok {
		t.Fatalf("2.5 matched: %+v", m)
	}
	if m, ok := MatchRecord(rec(a), prod("3.1"), nil); !ok || m.Status != "affected" {
		t.Fatalf("3.1: %+v %v", m, ok)
	}
}

func TestMatch_UnaffectedRangeNamesNoFix(t *testing.T) {
	a := Affected{Source: "cna", Vendor: "Example Controls", Product: "exampleplc", Versions: []Version{
		{Version: "1.0", Status: "affected", LessThan: "2.0", VersionType: "semver"},
		{Version: "2.0", Status: "unaffected", LessThan: "3.0", VersionType: "semver"},
	}}
	m, ok := MatchRecord(rec(a), prod("1.5"), nil)
	if !ok || !slices.Equal(m.FixedIn, []string{"2.0"}) {
		t.Fatalf("got %+v %v", m, ok)
	}
}

func TestMatch_ConflictingChangesAtOnePointArePossible(t *testing.T) {
	for _, order := range [][2]Change{
		{{At: "1.5", Status: "unaffected"}, {At: "1.5.0", Status: "affected"}},
		{{At: "1.5.0", Status: "affected"}, {At: "1.5", Status: "unaffected"}},
	} {
		r := rec(affectedRange("semver", "1.0.0", "2.0.0", "", order[0], order[1]))
		m, ok := MatchRecord(r, prod("1.6.0"), nil)
		if !ok || m.Status != "possible" {
			t.Errorf("%+v: got %+v %v", order, m, ok)
		}
	}
	// Positive control: the same two points with one status decide.
	r := rec(affectedRange("semver", "1.0.0", "2.0.0", "", Change{At: "1.5", Status: "unaffected"}, Change{At: "1.5.0", Status: "unaffected"}))
	if _, ok := MatchRecord(r, prod("1.6.0"), nil); ok {
		t.Fatal("agreeing changes did not clear")
	}
}

func TestMatch_ExactUnknownStatusIsPossible(t *testing.T) {
	a := Affected{Source: "cna", Vendor: "Example Controls", Product: "exampleplc", DefaultStatus: "unaffected",
		Versions: []Version{{Version: "3.1", Status: "unknown", VersionType: "semver"}}}
	if m, ok := MatchRecord(rec(a), prod("3.1"), nil); !ok || m.Status != "possible" {
		t.Fatalf("got %+v %v", m, ok)
	}
	if _, ok := MatchRecord(rec(a), prod("3.2"), nil); ok {
		t.Fatal("other version matched")
	}
}

func TestMatch_ClearedByChangeBeatsDefault(t *testing.T) {
	a := affectedRange("semver", "1.0.0", "2.0.0", "", Change{At: "1.5.0", Status: "unaffected"})
	a.DefaultStatus = "affected"
	if m, ok := MatchRecord(rec(a), prod("1.6.0"), nil); ok {
		t.Fatalf("matched: %+v", m)
	}
}

func TestMatch_DefaultStatusAffected(t *testing.T) {
	a := affectedRange("semver", "1.2.0", "1.4.0", "")
	a.DefaultStatus = "affected"
	if m, ok := MatchRecord(rec(a), prod("5.0.0"), nil); !ok || m.Status != "affected" {
		t.Fatalf("got %+v %v", m, ok)
	}
	a.DefaultStatus = "unaffected"
	if _, ok := MatchRecord(rec(a), prod("5.0.0"), nil); ok {
		t.Fatal("default unaffected matched")
	}
}

func TestMatch_AffectedBeatsPossibleAndFixedIn(t *testing.T) {
	poss := affectedRange("custom", "1.0", "9.0", "")
	poss.Versions[0].Changes = []Change{{At: "2.0", Status: "unaffected"}}
	aff := affectedRange("semver", "1.2.0", "1.4.0", "")
	aff.Source = "CISA-ADP"
	m, ok := MatchRecord(rec(poss, aff), prod("1.3.0"), nil)
	if !ok || m.Status != "affected" {
		t.Fatalf("got %+v %v", m, ok)
	}
	want := []string{"1.4.0", "2.0", "9.0"}
	if !slices.Equal(m.FixedIn, want) {
		t.Fatalf("FixedIn %q want %q", m.FixedIn, want)
	}
	m2, _ := MatchRecord(rec(aff, poss), prod("2019 R2"), nil)
	if m2.Status != "possible" {
		t.Fatalf("got %+v", m2)
	}
}

func TestMatch_FixedInKeepsOnlyUpgrades(t *testing.T) {
	a := Affected{Source: "cna", Vendor: "Example Controls", Product: "exampleplc", Versions: []Version{
		{Version: "1.0", Status: "affected", LessThan: "1.2", VersionType: "semver"},
		{Version: "2.0", Status: "affected", LessThan: "2.5", VersionType: "semver"},
	}}
	m, ok := MatchRecord(rec(a), prod("2.3"), nil)
	if !ok || !slices.Equal(m.FixedIn, []string{"2.5"}) {
		t.Fatalf("got %+v %v", m, ok)
	}
	// An uncomparable bound stays and sorts last.
	a.Versions = append(a.Versions, Version{Version: "2.0", Status: "affected", LessThan: "R3 fix", VersionType: "custom"})
	m, _ = MatchRecord(rec(a), prod("2.3"), nil)
	if !slices.Equal(m.FixedIn, []string{"2.5", "R3 fix"}) {
		t.Fatalf("got %q", m.FixedIn)
	}
	// An uncomparable installed version keeps every bound.
	m, _ = MatchRecord(rec(a), prod("2019 R2"), nil)
	if !slices.Equal(m.FixedIn, []string{"1.2", "2.5", "R3 fix"}) {
		t.Fatalf("got %q", m.FixedIn)
	}
}

func TestMatch_FixedInOrderAndDedup(t *testing.T) {
	a := Affected{Source: "cna", Vendor: "Example Controls", Product: "exampleplc", Versions: []Version{
		{Version: "1.0", Status: "affected", LessThan: "10.0", VersionType: "custom"},
		{Version: "1.0", Status: "affected", LessThan: "9.0", VersionType: "custom"},
		{Version: "1.0", Status: "affected", LessThan: "9.0", VersionType: "custom"},
		{Version: "1.0", Status: "affected", LessThan: "R2 fix", VersionType: "custom"},
		{Version: "1.0", Status: "affected", LessThan: "A fix", VersionType: "custom"},
	}}
	m, ok := MatchRecord(rec(a), prod("1.5"), nil)
	if !ok {
		t.Fatal("no match")
	}
	want := []string{"9.0", "10.0", "A fix", "R2 fix"}
	if !slices.Equal(m.FixedIn, want) {
		t.Fatalf("FixedIn %q want %q", m.FixedIn, want)
	}
}

func TestCompareVersion(t *testing.T) {
	cmp := []struct {
		a, b string
		want int
	}{{"1.2", "1.2.0", 0}, {"1.10", "1.9", 1}, {"0.9", "1.0", -1}, {"007", "7", 0}}
	for _, c := range cmp {
		got, ok := compareVersion(c.a, c.b)
		if !ok || got != c.want {
			t.Errorf("%q vs %q: %d %v", c.a, c.b, got, ok)
		}
	}
	long := make([]byte, 257)
	for i := range long {
		long[i] = '1'
	}
	for _, bad := range []string{"", "1..2", ".1", "1.", "1.x", "1.2-b", "-1", "+1", " 1", "1234567890123456789", string(long)} {
		if _, ok := compareVersion(bad, "1"); ok {
			t.Errorf("%q comparable", bad)
		}
	}
	if _, ok := compareVersion("123456789012345678", "1"); !ok {
		t.Error("18 digits must compare")
	}
}

func FuzzCompareVersion(f *testing.F) {
	for _, s := range []string{"1.2.3", "", "1..2", "99999999999999999999", "1.2.3-beta", "0", "\x00.1"} {
		f.Add(s, "1.2.3")
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		ab, okAB := compareVersion(a, b)
		ba, okBA := compareVersion(b, a)
		if okAB != okBA {
			t.Fatal("comparable is not symmetric")
		}
		if okAB && ab != -ba {
			t.Fatalf("not antisymmetric: %d %d", ab, ba)
		}
		if c, ok := compareVersion(a, a); ok && c != 0 {
			t.Fatal("not reflexive")
		}
	})
}

// The matcher version is part of the trust key of a stored match, so an empty
// version would make every matcher change invisible.
func TestMatcherVersionIsSet(t *testing.T) {
	// Version 2: an uncomparable exact unaffected version makes a default
	// affected entry possible, and a product with no vendor is not checked.
	if MatcherVersion != "2" {
		t.Errorf("MatcherVersion = %q, want 2", MatcherVersion)
	}
	if MatcherVersion == "" || strings.ContainsRune(MatcherVersion, 0x1f) {
		t.Errorf("MatcherVersion = %q, want a non-empty text with no 0x1f", MatcherVersion)
	}
}

// A Linux package has no vendor. It matches through an alias row, and with
// no alias row it cannot match at all: NoMatchReason says why, so that a
// caller reports it as not checked and never as "not listed".
func TestMatch_LinuxPackageNeedsAnAlias(t *testing.T) {
	rec := Record{ID: "CVE-2099-0400", Affected: []Affected{{Vendor: "openssl", Product: "openssl",
		Versions: []Version{{Version: "1.0.0", Status: "affected", LessThan: "3.0.0", VersionType: "semver"}}}}}
	pkg := Product{Source: "debian", Vendor: "", Name: "openssl", Version: "1.1.1"}
	a, err := LoadAliases(stringsReader(aliasHeader + "debian,,openssl,openssl,openssl\n"))
	if err != nil {
		t.Fatal(err)
	}
	if m, ok := MatchRecord(rec, pkg, a); !ok || m.Status != StatusAffected || m.Rule != RuleAlias {
		t.Errorf("with an alias row: %+v %v, want affected by alias", m, ok)
	}
	if got := NoMatchReason(pkg, a); got != "" {
		t.Errorf("NoMatchReason with an alias row = %q, want empty", got)
	}
	if got := NoMatchReason(pkg, nil); got != "no vendor" {
		t.Errorf("NoMatchReason with no alias row = %q, want %q", got, "no vendor")
	}
	// Control: a product with a vendor can match by name.
	if got := NoMatchReason(Product{Source: "windows.programs", Vendor: "Example", Name: "Editor"}, nil); got != "" {
		t.Errorf("control: NoMatchReason = %q, want empty", got)
	}
}
