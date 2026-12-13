package graph

import (
	"slices"
	"testing"

	"github.com/dd0wney/graphdb/pkg/storage"
	"github.com/oit-cyber/fiach/internal/cve"
)

// A Meta node that a build with another matcher wrote must read as no CVE
// pass. Its stamps match its basis, but the rules that made the answers are
// not the rules of this build.
func (e *loadEnv) vulns() Result {
	e.t.Helper()
	res, err := e.s.VulnerableSteppingStones(DefaultLimits)
	if err != nil {
		e.t.Fatalf("VulnerableSteppingStones: %v", err)
	}
	return res
}

func TestView_MetaOfAnotherMatcherReadsAsNotChecked(t *testing.T) {
	e := newLoadEnv(t)
	b1, _, _ := bundleAt(t, commitOne, recEditor)
	in := e.input(e.ref(buildZip(t, wsEng1, baseRows(t)), "WS-ENG-1"))
	in.Bundle = b1
	if _, err := e.s.Load(in); err != nil {
		t.Fatal(err)
	}
	meta := e.node(LabelMeta, "cve")
	if got := str(meta.Properties, "matcher"); got != cve.MatcherVersion {
		t.Errorf("Meta matcher = %q, want %q", got, cve.MatcherVersion)
	}
	// Positive control: the current matcher reads as checked.
	if r := e.cveOf("Example Editor", "1.5.0"); !r.Checked || !slices.Equal(cveIDs(r), []string{"CVE-2099-0100"}) {
		t.Fatalf("control: editor = %+v, want checked with CVE-2099-0100", r)
	}
	if res := e.vulns(); res.CVEStale || res.CVE.End == "" {
		t.Fatalf("control: CVEStale %t, CVE.End %q, want current CVE data", res.CVEStale, res.CVE.End)
	}
	for name, edit := range map[string]func() error{
		"matcher 1": func() error {
			return e.s.gs.PatchNodeForTenant(meta.ID, map[string]storage.Value{"matcher": storage.StringValue("1")}, nil, e.s.tenant)
		},
		"no matcher": func() error {
			return e.s.gs.PatchNodeForTenant(meta.ID, nil, []string{"matcher"}, e.s.tenant)
		},
	} {
		if err := edit(); err != nil {
			t.Fatal(err)
		}
		if r := e.cveOf("Example Editor", "1.5.0"); r.Checked || len(r.Matches) != 0 {
			t.Errorf("%s: editor = %+v, want not checked", name, r)
		}
		if res := e.vulns(); !res.CVEStale || res.CVE.End != "" {
			t.Errorf("%s: result CVEStale %t, CVE.End %q, want stale and no CVE data", name, res.CVEStale, res.CVE.End)
		}
	}
}
