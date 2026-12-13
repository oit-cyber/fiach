package graph

import (
	"testing"
)

// flowsFrom returns the undeclared flows whose source is the host key.
func flowsFrom(t *testing.T, s *site, key string) int {
	t.Helper()
	res, err := s.s.UndeclaredConduits(DefaultLimits)
	if err != nil {
		t.Fatalf("UndeclaredConduits: %v", err)
	}
	n := 0
	for _, f := range res.Flows {
		if f.From == key {
			n++
		}
	}
	return n
}

// A rerun of the same zip with a fixed claim moves the Collection to the
// verified Host. The share of the Collection in the edges of the old Host,
// and its FROM_COLLECTION edge, go away: no ghost flow stays.
func TestRerun_FixedClaimLeavesNoGhost(t *testing.T) {
	s := newSite(t, invWS, invP1)
	zipBytes := buildZip(t, wsEng1, map[string]string{
		artifactConnections: conn("192.0.2.10", "198.51.100.20", 502), artifactLogons: "", artifactSoftware: "", artifactYaraHits: "",
	})
	bad := s.ref(zipBytes, "WS-ENG-2X")
	s.loadEnv.load(bad)
	ghost := Key(LabelHost, "collection:"+bad.ZipSHA256)
	// Positive control: the check sees the flow of the unverified Host.
	if n := flowsFrom(t, s, ghost); n == 0 {
		t.Fatal("control: load 1 shows no flow from the unverified Host")
	}

	s.loadEnv.load(CollectionRef{ZipSHA256: bad.ZipSHA256, AssetID: "WS-ENG-1"})
	if n := flowsFrom(t, s, ghost); n != 0 {
		t.Errorf("after the fixed claim, %d flows still come from the unverified Host", n)
	}
	if n := flowsFrom(t, s, hk("WS-ENG-1")); n == 0 {
		t.Error("after the fixed claim, no flow comes from WS-ENG-1")
	}
	ghostNode := s.node(LabelHost, "collection:"+bad.ZipSHA256)
	if ghostNode == nil {
		t.Fatal("no unverified Host node")
	}
	out, err := s.s.gs.GetOutgoingEdgesForTenant(ghostNode.ID, s.s.tenant)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range out {
		if e.Type == EdgeFromCollection || e.Type == EdgeFlowsTo {
			t.Errorf("the unverified Host keeps a %s edge", e.Type)
		}
	}
}

// A PLC added to the inventory turns the anonymous zone peer of load 1 into
// the asset. A rerun of the same zip gives one path, to the asset.
func TestRerun_PeerBecomesAnAsset(t *testing.T) {
	s := newSite(t, invWS)
	s.collect("WS-ENG-1", wsEng1, wsToPLC())
	s.load()
	peer := Key(LabelHost, "ot-cell", "198.51.100.20")
	// Positive control: load 1 reaches the anonymous zone peer.
	if _, ok := findPath(s.reach(DefaultLimits).Paths, hk("WS-ENG-1"), peer); !ok {
		t.Fatal("control: load 1 has no path to the zone peer")
	}

	s.setInventory(invWS, invP1)
	s.load()
	res := s.reach(DefaultLimits)
	if len(res.Paths) != 1 {
		t.Errorf("paths = %d, want 1: %+v", len(res.Paths), res.Paths)
	}
	if _, ok := findPath(res.Paths, hk("WS-ENG-1"), hk("PLC-1")); !ok {
		t.Error("no path to PLC-1")
	}
}

// Control: a rerun removes only the share of the Collection that reloads.
// The share of another Collection in the same edge stays.
func TestRerun_KeepsTheShareOfAnotherCollection(t *testing.T) {
	s := newSite(t, invWS)
	s.collect("WS-ENG-1", wsEng1, wsToPLC())
	s.collect("WS-ENG-1", wsEng1, map[string]string{
		artifactConnections: conn("192.0.2.10", "198.51.100.20", 502),
		artifactLogons:      logon("alice", sidAlice, 2, ""),
	})
	s.load()
	peer := Key(LabelHost, "ot-cell", "198.51.100.20")

	// Only the first zip reruns, with PLC-1 now in the inventory.
	s.setInventory(invWS, invP1)
	s.loadEnv.load(s.refs[0])
	res := s.reach(DefaultLimits)
	if _, ok := findPath(res.Paths, hk("WS-ENG-1"), hk("PLC-1")); !ok {
		t.Error("the rerun zip gives no path to PLC-1")
	}
	if _, ok := findPath(res.Paths, hk("WS-ENG-1"), peer); !ok {
		t.Error("the share of the zip that did not rerun went away")
	}
}
