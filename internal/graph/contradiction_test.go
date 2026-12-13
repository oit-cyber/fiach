package graph

import (
	"slices"
	"testing"

	"github.com/oit-cyber/fiach/internal/asset"
)

// invWSNotEnrolled is WS-ENG-1 with no host_id: no zip can verify it.
const invWSNotEnrolled = "WS-ENG-1,,ws-eng-1.corp.example,IT,no,yes,,192.0.2.10,it-lan,,,\n"

// wrongID is a zip of WS-ENG-1 whose HostID differs from the inventory.
var wrongID = zipHost{wsEng1.hostname, wsEng1.fqdn, "11111111-2222-3333-4444-555555555555"}

func wsToPLC() map[string]string {
	return map[string]string{artifactConnections: conn("192.0.2.10", "198.51.100.20", 502)}
}

func coverageEntry(t *testing.T, res Result, key string) HostCoverage {
	t.Helper()
	for _, c := range res.Coverage {
		if c.HostKey == key {
			return c
		}
	}
	t.Fatalf("no coverage entry for %s", key)
	return HostCoverage{}
}

// A contradiction is derived from the complete Collections at read time. A
// rerun that verifies the same zip with a corrected inventory clears it,
// because the Collection that claimed the asset now names its Host.
func TestContradiction_ClearsWhenTheSameZipVerifies(t *testing.T) {
	s := newSite(t, invWSNotEnrolled, invP1)
	s.collect("WS-ENG-1", wsEng1, wsToPLC())
	s.load()
	res := s.reach(DefaultLimits)
	if h := res.Hosts[hk("WS-ENG-1")]; h.Class != "OT" || !h.Contradicted {
		t.Errorf("load 1: WS-ENG-1 = %+v, want OT and contradicted", h)
	}

	// Load 2: the inventory now holds the host_id, and the same zip reruns.
	s.setInventory(invWS, invP1)
	s.load()
	res = s.reach(DefaultLimits)
	if len(res.Paths) != 1 {
		t.Fatalf("load 2: paths = %d, want 1", len(res.Paths))
	}
	if _, ok := findPath(res.Paths, hk("WS-ENG-1"), hk("PLC-1")); !ok {
		t.Error("load 2: no path WS-ENG-1 to PLC-1")
	}
	h := res.Hosts[hk("WS-ENG-1")]
	if h.Class != "IT" || h.Contradicted || len(h.Mismatches) != 0 {
		t.Errorf("load 2: WS-ENG-1 = %+v, want IT and not contradicted", h)
	}
	if c := coverageEntry(t, res, hk("WS-ENG-1")); !c.Verified || !c.Complete || c.Contradicted {
		t.Errorf("load 2: coverage = %+v, want verified, complete, not contradicted", c)
	}
}

// Control: a zip that contradicts the inventory keeps the host OT after a
// rerun of the same zip.
func TestContradiction_StaysWhileTheZipStillContradicts(t *testing.T) {
	s := newSite(t, invWS, invP1)
	s.collect("WS-ENG-1", wrongID, wsToPLC())
	s.load()
	s.load()
	res := s.reach(DefaultLimits)
	h := res.Hosts[hk("WS-ENG-1")]
	if h.Class != "OT" || !h.Contradicted || !slices.Equal(h.Mismatches, []string{asset.MismatchHostID}) {
		t.Errorf("WS-ENG-1 = %+v, want OT, contradicted, mismatch %q", h, asset.MismatchHostID)
	}
	if _, ok := findPath(res.Paths, hk("WS-ENG-1"), hk("PLC-1")); ok {
		t.Error("a contradicted host is a source as IT")
	}
}

// Two zips claim one asset: one verifies and one does not. The asset stays
// contradicted, and the result says so on the host and on its coverage line.
func TestContradiction_TwoZipsOneAsset(t *testing.T) {
	s := newSite(t, invWS, invP1)
	s.collect("WS-ENG-1", wsEng1, wsToPLC())
	s.collect("WS-ENG-1", wrongID, nil)
	s.load()
	res := s.reach(DefaultLimits)
	h := res.Hosts[hk("WS-ENG-1")]
	if h.Class != "OT" || !h.Contradicted || !slices.Equal(h.Mismatches, []string{asset.MismatchHostID}) {
		t.Errorf("WS-ENG-1 = %+v, want OT, contradicted, mismatch %q", h, asset.MismatchHostID)
	}
	c := coverageEntry(t, res, hk("WS-ENG-1"))
	if !c.Verified || !c.Contradicted || !slices.Equal(c.Mismatches, []string{asset.MismatchHostID}) {
		t.Errorf("coverage = %+v, want verified and contradicted with the mismatch", c)
	}
	// Positive control: PLC-1 is not contradicted.
	if p := res.Hosts[hk("PLC-1")]; p.Contradicted {
		t.Errorf("control: PLC-1 = %+v is contradicted", p)
	}
}
