package graph

import (
	"slices"
	"strings"
	"testing"

	"github.com/dd0wney/graphdb/pkg/storage"

	"github.com/oit-cyber/fiach/internal/cve"
)

// flowsFrom returns the undeclared flows, of both lists, whose source is the
// host key.
func flowsFrom(t *testing.T, s *site, key string) int {
	t.Helper()
	res, err := s.s.UndeclaredConduits(DefaultLimits)
	if err != nil {
		t.Fatalf("UndeclaredConduits: %v", err)
	}
	n := 0
	for _, f := range slices.Concat(res.Flows, res.UnknownZoneFlows) {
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

// loadWith loads the refs of the site with a bundle.
func (s *site) loadWith(b *cve.Bundle) {
	s.t.Helper()
	in := s.input(s.refs...)
	in.Bundle = b
	if _, err := s.s.Load(in); err != nil {
		s.t.Fatalf("Load: %v", err)
	}
}

func (s *site) vulns() Result {
	s.t.Helper()
	res, err := s.s.VulnerableSteppingStones(DefaultLimits)
	if err != nil {
		s.t.Fatalf("VulnerableSteppingStones: %v", err)
	}
	return res
}

// The inventory firmware of PLC-1 moves from 2.1.0 to 2.2.0. The INSTALLED
// edge to the old firmware goes, so the CVE of 2.1.0 is no longer reported,
// and a later bundle checks the host: it is not unchecked for ever.
func TestRerun_FirmwareChangeReplacesTheEdge(t *testing.T) {
	s := newSite(t, invWS, invP1)
	s.collect("WS-ENG-1", wsEng1, wsToPLC())
	b1, _, _ := bundleFile(t, recPLC)
	s.loadWith(b1)
	// Positive control: 2.1.0 is affected.
	if res := s.vulns(); len(res.Vulns) != 1 || res.Vulns[0].Status != "affected" {
		t.Fatalf("control: load 1 vulns = %+v, want one affected", res.Vulns)
	}

	s.setInventory(invWS, strings.Replace(invP1, "2.1.0", "2.2.0", 1))
	s.loadWith(b1)
	res := s.vulns()
	if len(res.Vulns) != 0 {
		t.Errorf("load 2: vulns = %+v, want none for firmware 2.2.0", res.Vulns)
	}
	if slices.Contains(res.Unchecked, hk("PLC-1")) {
		t.Errorf("load 2: PLC-1 is unchecked")
	}

	b2, _, _ := bundleAt(t, commitTwo, recPLC)
	s.loadWith(b2)
	if res := s.vulns(); slices.Contains(res.Unchecked, hk("PLC-1")) {
		t.Errorf("load 3: PLC-1 is unchecked after a new bundle")
	}
}

// An asset that left the inventory is no longer an inventory Host and no
// longer a source of query 1.
func TestRerun_AssetRemovedFromInventoryIsNoSource(t *testing.T) {
	s := newSite(t, invWS, invP1)
	s.collect("WS-ENG-1", wsEng1, wsToPLC())
	s.load()
	// Positive control: WS-ENG-1 is a source while it is in the inventory.
	if _, ok := findPath(s.reach(DefaultLimits).Paths, hk("WS-ENG-1"), hk("PLC-1")); !ok {
		t.Fatal("control: load 1 has no path from WS-ENG-1")
	}
	s.setInventory(invP1)
	s.loadEnv.load()
	res := s.reach(DefaultLimits)
	if len(res.Paths) != 0 {
		t.Errorf("paths = %+v, want none: WS-ENG-1 left the inventory", res.Paths)
	}
	ws := s.node(LabelHost, "WS-ENG-1")
	out, err := s.s.gs.GetOutgoingEdgesForTenant(ws.ID, s.s.tenant)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range out {
		if e.Type == EdgeInZone {
			t.Error("the removed asset keeps its IN_ZONE edge")
		}
	}
	// Control: an asset that stays in the inventory keeps its IN_ZONE edge.
	plc := s.node(LabelHost, "PLC-1")
	in, err := s.s.gs.GetOutgoingEdgesForTenant(plc.ID, s.s.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(in, func(e *storage.Edge) bool { return e.Type == EdgeInZone }) {
		t.Error("control: PLC-1 lost its IN_ZONE edge")
	}
}

// A Host that left the inventory keeps its complete Collection, so a walk
// still reaches it. It has no positive IT tag any more, so it is OT, and the
// result says that it left the inventory and does not call it verified.
func TestRerun_AssetRemovedFromInventoryReadsAsOT(t *testing.T) {
	build := func(t *testing.T) *site {
		s := newSite(t, invWS, invJump, invP1)
		s.collect("WS-ENG-1", wsEng1, map[string]string{artifactConnections: conn("192.0.2.10", "203.0.113.5", 3389)})
		s.collect("JUMP-1", jump1, map[string]string{artifactConnections: conn("203.0.113.5", "198.51.100.20", 502)})
		s.load()
		return s
	}
	t.Run("removed", func(t *testing.T) {
		s := build(t)
		if h := s.reach(DefaultLimits).Hosts[hk("JUMP-1")]; h.Class != "IT" || h.Former {
			t.Fatalf("control: load 1 JUMP-1 = %+v, want IT", h)
		}
		// Load 2 has no JUMP-1 row and reruns no zip, so the edges and the
		// complete Collection of JUMP-1 stay.
		s.setInventory(invWS, invP1)
		s.loadEnv.load()
		res := s.reach(DefaultLimits)
		h, ok := res.Hosts[hk("JUMP-1")]
		if !ok {
			t.Fatalf("JUMP-1 is not named by the result: %+v", res.Paths)
		}
		if h.Class != "OT" || !h.Former {
			t.Errorf("JUMP-1 = %+v, want OT and Former", h)
		}
		c := coverageEntry(t, res, hk("JUMP-1"))
		if !c.Former {
			t.Errorf("JUMP-1 coverage = %+v, want Former", c)
		}
	})
	t.Run("control: still in the inventory", func(t *testing.T) {
		s := build(t)
		s.loadEnv.load()
		res := s.reach(DefaultLimits)
		h := res.Hosts[hk("JUMP-1")]
		if h.Class != "IT" || h.Former {
			t.Errorf("control: JUMP-1 = %+v, want IT and not Former", h)
		}
		if c := coverageEntry(t, res, hk("JUMP-1")); c.Former {
			t.Errorf("control: JUMP-1 coverage = %+v, want not Former", c)
		}
	})
}
