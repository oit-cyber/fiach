package graph

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/oit-cyber/fiach/internal/cve"
	"github.com/oit-cyber/fiach/internal/evidence"
)

const (
	jumpHostID = "1a2b3c4d-0000-4000-8000-000000000001"
	plc1HostID = "1a2b3c4d-0000-4000-8000-000000000011"
	plc2HostID = "1a2b3c4d-0000-4000-8000-000000000012"
	oddHostID  = "1a2b3c4d-0000-4000-8000-000000000021"
	ws3HostID  = "1a2b3c4d-0000-4000-8000-000000000031"

	invJump = "JUMP-1,,jump-1.corp.example,IT,no,yes," + jumpHostID + ",203.0.113.5,dmz,,,\n"
	invP1   = "PLC-1,,plc-1.plant.example,OT,yes,yes," + plc1HostID + ",198.51.100.20,ot-cell,Example Controls,exampleplc,2.1.0\n"
	invP2   = "PLC-2,,plc-2.plant.example,OT,no,yes," + plc2HostID + ",198.51.100.21,ot-cell,Example Controls,exampleplc,2.1.0\n"
	invP3   = "PLC-3,,plc-3.plant.example,OT,yes,yes,,198.51.100.22,ot-cell,,,\n"
	// invOdd is tagged IT but sits in the OT zone prefix.
	invOdd = "WS-ODD,,ws-odd.corp.example,IT,no,yes," + oddHostID + ",198.51.100.77,it-lan,,,\n"
	invWS3 = "WS-ENG-3,,ws-eng-3.corp.example,IT,no,yes," + ws3HostID + ",192.0.2.12,it-lan,,,\n"
)

var (
	jump1 = zipHost{"jump-1", "jump-1.corp.example", jumpHostID}
	plc1  = zipHost{"plc-1", "plc-1.plant.example", plc1HostID}
	odd   = zipHost{"ws-odd", "ws-odd.corp.example", oddHostID}
	ws3   = zipHost{"ws-eng-3", "ws-eng-3.corp.example", ws3HostID}
)

// site is a scratch graph that a test fills with collections.
type site struct {
	*loadEnv
	refs []CollectionRef
}

func newSite(t *testing.T, rows ...string) *site {
	t.Helper()
	return &site{loadEnv: newLoadEnv(t, rows...)}
}

// collect adds one verified collection. The artifacts are empty unless set
// gives rows for them.
func (s *site) collect(assetID string, h zipHost, set map[string]string) {
	s.t.Helper()
	rows := map[string]string{artifactConnections: "", artifactLogons: "", artifactSoftware: "", artifactYaraHits: ""}
	maps.Copy(rows, set)
	s.refs = append(s.refs, s.ref(buildZip(s.t, h, rows), assetID))
}

func (s *site) load() { s.t.Helper(); s.loadEnv.load(s.refs...) }

func (s *site) conduits(rows ...string) {
	s.t.Helper()
	if err := s.zones.LoadConduits(strings.NewReader("from_zone,to_zone,protocol,port,description\n" + strings.Join(rows, ""))); err != nil {
		s.t.Fatalf("LoadConduits: %v", err)
	}
}

// conn is an outgoing connection row from a local address.
func conn(local, remote string, port int) string {
	return fmt.Sprintf(`{"Proto":"tcp","LocalIP":%q,"LocalPort":49152,"RemoteIP":%q,"RemotePort":%d,"State":"ESTABLISHED","Pid":4100,"Process":"engtool.exe"}`+"\n", local, remote, port)
}

const sidAlice = "S-1-5-21-1-2-3-1001"

// logon is a 4624 row. An empty src is a local logon, so no path hop.
func logon(account, sid string, typ int, src string) string {
	return fmt.Sprintf(`{"Account":%q,"Domain":"CORP","SID":%q,"LogonType":%d,"SourceIP":%q,"Time":"2026-12-12T08:30:00Z","EventID":4624}`+"\n", account, sid, typ, src)
}

func hk(assetID string) string { return Key(LabelHost, assetID) }

func accountKey(name, sid string) string { return Key(LabelAccount, "CORP", name, sid) }

func findPath(paths []Path, src, tgt string) (Path, bool) {
	for _, p := range paths {
		if p.Source == src && p.Target == tgt {
			return p, true
		}
	}
	return Path{}, false
}

func hopTargets(p Path) []string {
	out := make([]string, len(p.Hops))
	for i, h := range p.Hops {
		out[i] = h.To
	}
	return out
}

func (s *site) reach(l Limits) Result {
	s.t.Helper()
	res, err := s.s.ReachOT(l)
	if err != nil {
		s.t.Fatalf("ReachOT: %v", err)
	}
	return res
}

// wsToPLCViaJump holds WS-ENG-1 to JUMP-1 to PLC-1.
func wsToPLCViaJump(t *testing.T, rows ...string) *site {
	t.Helper()
	if len(rows) == 0 {
		rows = []string{invWS, invJump, invP1}
	}
	s := newSite(t, rows...)
	s.collect("WS-ENG-1", wsEng1, map[string]string{artifactConnections: conn("192.0.2.10", "203.0.113.5", 3389)})
	s.collect("JUMP-1", jump1, map[string]string{artifactConnections: conn("203.0.113.5", "198.51.100.20", 502)})
	s.load()
	return s
}

func TestReachOT_ShortestPathAndZoneCrossings(t *testing.T) {
	s := wsToPLCViaJump(t)
	res := s.reach(DefaultLimits)
	if res.Query == "" {
		t.Error("Query is empty")
	}
	p, ok := findPath(res.Paths, hk("WS-ENG-1"), hk("PLC-1"))
	if !ok {
		t.Fatalf("no path WS-ENG-1 to PLC-1 in %+v", res.Paths)
	}
	if want := []string{hk("JUMP-1"), hk("PLC-1")}; !slices.Equal(hopTargets(p), want) {
		t.Errorf("hops go to %v, want %v", hopTargets(p), want)
	}
	if want := []string{"it-lan -> dmz", "dmz -> ot-cell"}; !slices.Equal(p.ZoneCrossings, want) {
		t.Errorf("ZoneCrossings = %v, want %v", p.ZoneCrossings, want)
	}
	h := p.Hops[0]
	if h.From != hk("WS-ENG-1") || h.Edge != EdgeFlowsTo || !slices.Equal(h.Detail, []string{"tcp/3389"}) {
		t.Errorf("first hop = %+v", h)
	}
	if len(h.Refs) == 0 || len(h.Refs) > maxEdgeRefs || h.Refs[0].RecordSHA256 == "" {
		t.Errorf("first hop refs = %+v, want the record references of the view", h.Refs)
	}
	// The jump host is IT, so it is a source with a one-hop path.
	if q, ok := findPath(res.Paths, hk("JUMP-1"), hk("PLC-1")); !ok || len(q.Hops) != 1 {
		t.Errorf("JUMP-1 to PLC-1 = %+v (found %v), want one hop", q, ok)
	}

	// Positive control: a direct flow makes the path one hop, so the search
	// does return the shortest and not the first.
	d := newSite(t, invWS, invJump, invP1)
	d.collect("WS-ENG-1", wsEng1, map[string]string{
		artifactConnections: conn("192.0.2.10", "203.0.113.5", 3389) + conn("192.0.2.10", "198.51.100.20", 443),
	})
	d.collect("JUMP-1", jump1, map[string]string{artifactConnections: conn("203.0.113.5", "198.51.100.20", 502)})
	d.load()
	dp, ok := findPath(d.reach(DefaultLimits).Paths, hk("WS-ENG-1"), hk("PLC-1"))
	if !ok || len(dp.Hops) != 1 {
		t.Errorf("control: path = %+v (found %v), want one hop", dp, ok)
	}
}

func TestReachOT_RemoteLogonIsAHop(t *testing.T) {
	// A logon type 10 from the address of PLC-1 is a REMOTE_LOGON from PLC-1
	// to WS-ENG-1. The path from PLC-1 runs the other way, so the target is
	// PLC-1 and the source is WS-ENG-1 only when a logon from WS-ENG-1 lands
	// on PLC-1.
	s := newSite(t, invWS, invP1)
	s.collect("PLC-1", plc1, map[string]string{artifactLogons: logon("alice", sidAlice, 10, "192.0.2.10")})
	s.load()
	p, ok := findPath(s.reach(DefaultLimits).Paths, hk("WS-ENG-1"), hk("PLC-1"))
	if !ok || len(p.Hops) != 1 || p.Hops[0].Edge != EdgeRemoteLogon {
		t.Fatalf("path = %+v (found %v), want one REMOTE_LOGON hop", p, ok)
	}
	// The detail names the account by domain and name, not by key hash.
	if want := []string{`CORP\alice type 10`}; !slices.Equal(p.Hops[0].Detail, want) {
		t.Errorf("Detail = %v, want %v", p.Hops[0].Detail, want)
	}
	if strings.Contains(strings.Join(p.Hops[0].Detail, " "), accountKey("alice", sidAlice)) {
		t.Error("Detail holds the account key hash")
	}
}

// A hostile account name stays byte-exact in the detail. The report escapes
// it.
func TestReachOT_RemoteLogonDetailKeepsTheNameBytes(t *testing.T) {
	s := newSite(t, invWS, invP1)
	name := "adm" + "\u202e" + "nil"
	s.collect("PLC-1", plc1, map[string]string{artifactLogons: logon(name, sidAlice, 10, "192.0.2.10")})
	s.load()
	p, ok := findPath(s.reach(DefaultLimits).Paths, hk("WS-ENG-1"), hk("PLC-1"))
	if !ok || len(p.Hops) != 1 {
		t.Fatalf("path = %+v (found %v), want one hop", p, ok)
	}
	if want := []string{"CORP\\adm\u202enil type 10"}; !slices.Equal(p.Hops[0].Detail, want) {
		t.Errorf("Detail = %q, want %q", p.Hops[0].Detail, want)
	}
}

func TestReachOT_IgnoresNonPathEdges(t *testing.T) {
	// The hosts share a zone conduit, a logon account and a software node.
	// None of these is a path edge.
	build := func(flow string) *site {
		s := newSite(t, invWS, invP1)
		s.conduits("it-lan,ot-cell,tcp,502,Synthetic engineering\n")
		shared := map[string]string{
			artifactLogons:   logon("alice", sidAlice, 2, ""),
			artifactSoftware: `{"Source":"windows.programs","Publisher":"Example Software","Name":"Example Editor","Version":"1.5.0"}` + "\n",
		}
		ws := maps.Clone(shared)
		ws[artifactConnections] = flow
		s.collect("WS-ENG-1", wsEng1, ws)
		s.collect("PLC-1", plc1, shared)
		s.load()
		return s
	}
	res := build("").reach(DefaultLimits)
	if _, ok := findPath(res.Paths, hk("WS-ENG-1"), hk("PLC-1")); ok {
		t.Errorf("a path exists through a Zone, Account or Software node: %+v", res.Paths)
	}
	// Positive control: the same hosts joined by a FLOWS_TO edge are found.
	res = build(conn("192.0.2.10", "198.51.100.20", 502)).reach(DefaultLimits)
	if _, ok := findPath(res.Paths, hk("WS-ENG-1"), hk("PLC-1")); !ok {
		t.Errorf("control: no path with a FLOWS_TO edge: %+v", res.Paths)
	}
}

func TestReachOT_HopLimit(t *testing.T) {
	s := wsToPLCViaJump(t)
	res := s.reach(Limits{Hops: 1, Max: 1000})
	if _, ok := findPath(res.Paths, hk("WS-ENG-1"), hk("PLC-1")); ok {
		t.Error("a two-hop path was found with a limit of one hop")
	}
	if _, ok := findPath(res.Paths, hk("JUMP-1"), hk("PLC-1")); !ok {
		t.Error("control: the one-hop path is missing")
	}
	if _, ok := findPath(s.reach(Limits{Hops: 2, Max: 1000}).Paths, hk("WS-ENG-1"), hk("PLC-1")); !ok {
		t.Error("control: the two-hop path is missing with a limit of two")
	}
	if _, err := s.s.ReachOT(Limits{Hops: 11, Max: 10}); err == nil {
		t.Error("a limit of 11 hops was accepted")
	}
	if _, err := s.s.ReachOT(Limits{Hops: 10, Max: 10}); err != nil {
		t.Errorf("control: a limit of 10 hops was refused: %v", err)
	}
	if _, err := s.s.ReachOT(Limits{Hops: 0, Max: 10}); err == nil {
		t.Error("a limit of 0 hops was accepted")
	}
	if _, err := s.s.ReachOT(Limits{Hops: 2, Max: 0}); err == nil {
		t.Error("a cap of 0 results was accepted")
	}
}

func TestReachOT_CapSetsCapped(t *testing.T) {
	s := wsToPLCViaJump(t)
	all := s.reach(Limits{Hops: 6, Max: 1000})
	if all.Capped || all.PeersCapped || len(all.Paths) < 2 {
		t.Fatalf("control: Capped = %v with %d paths, want an uncapped result of at least two", all.Capped, len(all.Paths))
	}
	one := s.reach(Limits{Hops: 6, Max: 1})
	if !one.Capped || one.PeersCapped || len(one.Paths) != 1 {
		t.Errorf("Capped = %v, PeersCapped = %v with %d paths, want true, false and 1", one.Capped, one.PeersCapped, len(one.Paths))
	}
	exact := s.reach(Limits{Hops: 6, Max: len(all.Paths)})
	if exact.Capped {
		t.Error("Capped is set when the result fits the cap exactly")
	}
}

func TestReachOT_UnknownPeerListedNotTarget(t *testing.T) {
	s := newSite(t, invWS, invP1)
	s.collect("WS-ENG-1", wsEng1, map[string]string{
		artifactConnections: conn("192.0.2.10", "2001:db8::99", 443) + conn("192.0.2.10", "198.51.100.99", 443),
	})
	s.load()
	res := s.reach(DefaultLimits)
	unknown := Key(LabelHost, "unknown", "2001:db8::99")
	if _, ok := findPath(res.Paths, hk("WS-ENG-1"), unknown); ok {
		t.Error("an unknown-zone peer is an OT target")
	}
	up, ok := findPath(res.UnknownPeers, hk("WS-ENG-1"), unknown)
	if !ok || len(up.Hops) != 1 {
		t.Fatalf("UnknownPeers = %+v, want the path to the peer", res.UnknownPeers)
	}
	// Positive control: a peer in an OT zone prefix is a target.
	zonePeer := Key(LabelHost, "ot-cell", "198.51.100.99")
	if _, ok := findPath(res.Paths, hk("WS-ENG-1"), zonePeer); !ok {
		t.Errorf("control: the peer in the OT zone is not a target: %+v", res.Paths)
	}
	if _, ok := findPath(res.UnknownPeers, hk("WS-ENG-1"), zonePeer); ok {
		t.Error("control: a peer in a known zone is listed as unknown")
	}
}

func TestReachOT_ITTaggedAssetInOTZoneIsOT(t *testing.T) {
	// WS-ODD is tagged IT but sits in an OT zone prefix. It is a target, and
	// it is a source of nothing, although it has an outgoing flow.
	build := func() *site {
		s := newSite(t, invWS, invOdd, invP1)
		s.collect("WS-ENG-1", wsEng1, map[string]string{artifactConnections: conn("192.0.2.10", "198.51.100.77", 443)})
		s.collect("WS-ODD", odd, map[string]string{artifactConnections: conn("198.51.100.77", "198.51.100.20", 502)})
		s.load()
		return s
	}
	odds := build()
	res := odds.reach(DefaultLimits)
	if _, ok := findPath(res.Paths, hk("WS-ENG-1"), hk("WS-ODD")); !ok {
		t.Error("the IT-tagged asset in an OT zone is not an OT target")
	}
	for _, p := range res.Paths {
		if p.Source == hk("WS-ODD") {
			t.Errorf("WS-ODD is a source of %+v, want it a source of nothing", p)
		}
	}
	// Positive control: WS-ODD has an outgoing flow, so the lack of a path
	// from it is the class rule. The same flow from an IT host is a path.
	c := newSite(t, invWS, invP1)
	c.collect("WS-ENG-1", wsEng1, map[string]string{artifactConnections: conn("192.0.2.10", "198.51.100.20", 502)})
	c.load()
	if _, ok := findPath(c.reach(DefaultLimits).Paths, hk("WS-ENG-1"), hk("PLC-1")); !ok {
		t.Error("control: the same flow from an IT host gives no path")
	}
	if out, err := odds.view().VisibleOutgoing(odds.node(LabelHost, "WS-ODD").ID, EdgeFlowsTo); err != nil || len(out) == 0 {
		t.Errorf("control: WS-ODD has %d outgoing flows (err %v), want at least one", len(out), err)
	}
	// An IT-tagged asset in an IT zone is not a target.
	d := newSite(t, invWS, invWS2)
	d.collect("WS-ENG-1", wsEng1, map[string]string{artifactConnections: conn("192.0.2.10", "192.0.2.11", 445)})
	d.load()
	if res := d.reach(DefaultLimits); len(res.Paths) != 0 {
		t.Errorf("control: paths = %+v, want none to an IT asset", res.Paths)
	}
}

// oddSite holds WS-ENG-1 with a logon of alice and a flow to WS-ODD, an asset
// that the inventory tags IT and the zone register puts in it-lan and in
// ot-cell (its address is in the ot-cell prefix). Its zone column says
// it-lan, so the zone property of the Host holds only that one.
func oddSite(t *testing.T, flow string, conduits ...string) *site {
	t.Helper()
	s := newSite(t, invWS, invOdd)
	if len(conduits) > 0 {
		s.conduits(conduits...)
	}
	s.collect("WS-ENG-1", wsEng1, map[string]string{
		artifactLogons: logon("alice", sidAlice, 2, ""), artifactConnections: flow,
	})
	s.load()
	return s
}

func TestReachOT_HostInTwoZonesCrossesIntoTheSecond(t *testing.T) {
	s := oddSite(t, conn("192.0.2.10", "198.51.100.77", 443))
	p, ok := findPath(s.reach(DefaultLimits).Paths, hk("WS-ENG-1"), hk("WS-ODD"))
	if !ok {
		t.Fatal("no path to WS-ODD")
	}
	if want := []string{"it-lan -> ot-cell"}; !slices.Equal(p.ZoneCrossings, want) {
		t.Errorf("ZoneCrossings = %v, want %v: WS-ODD is in ot-cell by its address", p.ZoneCrossings, want)
	}
	// Positive control: a host in one zone only names no zone that is not its.
	q, ok := findPath(wsToPLCViaJump(t).reach(DefaultLimits).Paths, hk("WS-ENG-1"), hk("PLC-1"))
	if !ok || !slices.Equal(q.ZoneCrossings, []string{"it-lan -> dmz", "dmz -> ot-cell"}) {
		t.Errorf("control: path = %+v (found %v)", q, ok)
	}
}

func TestCredentialBridge_HostInTwoZonesIsOT(t *testing.T) {
	res, err := oddSite(t, conn("192.0.2.10", "198.51.100.77", 443)).s.CredentialBridge(DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Bridges) != 1 || !slices.Equal(res.Bridges[0].OTHosts, []string{hk("WS-ODD")}) {
		t.Fatalf("bridges = %+v, want alice into WS-ODD", res.Bridges)
	}
	// Positive control: with no flow into WS-ODD the same logon is no bridge.
	res, err = oddSite(t, "").s.CredentialBridge(DefaultLimits)
	if err != nil || len(res.Bridges) != 0 {
		t.Errorf("control: bridges = %+v (err %v), want none", res.Bridges, err)
	}
}

func TestUndeclaredConduits_HostInTwoZonesIsReportedForTheSecond(t *testing.T) {
	flow := conn("192.0.2.10", "198.51.100.77", 443)
	res, err := oddSite(t, flow).s.UndeclaredConduits(DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Flows) != 1 {
		t.Fatalf("flows = %+v, want one flow it-lan to ot-cell", res.Flows)
	}
	if f := res.Flows[0]; f.From != hk("WS-ENG-1") || f.To != hk("WS-ODD") || f.FromZone != "it-lan" || f.ToZone != "ot-cell" || f.Service != "tcp/443" {
		t.Errorf("flow = %+v", f)
	}
	// Positive control: the conduit it-lan to ot-cell on tcp/443 silences it.
	res, err = oddSite(t, flow, "it-lan,ot-cell,tcp,443,Synthetic engineering\n").s.UndeclaredConduits(DefaultLimits)
	if err != nil || len(res.Flows) != 0 {
		t.Errorf("control: flows = %+v (err %v), want none with a declared conduit", res.Flows, err)
	}
}

// bridgeRefSite holds alice with 12 logons on each of WS-ENG-1 and WS-ENG-3
// (24 IT logon references) and a flow from WS-ENG-1 to PLC-1. PLC-1 has no
// logon of alice, so the only evidence of the OT side is the flow.
func bridgeRefSite(t *testing.T) *site {
	t.Helper()
	logons := func() string {
		var rows strings.Builder
		for i := range 12 {
			fmt.Fprintf(&rows, `{"Account":"alice","Domain":"CORP","SID":%q,"LogonType":2,"SourceIP":"","Time":"2026-12-12T08:%02d:00Z","EventID":4624}`+"\n", sidAlice, i)
		}
		return rows.String()
	}
	s := newSite(t, invWS, invWS3, invP1)
	s.collect("WS-ENG-1", wsEng1, map[string]string{artifactLogons: logons(), artifactConnections: conn("192.0.2.10", "198.51.100.20", 502)})
	s.collect("WS-ENG-3", ws3, map[string]string{artifactLogons: logons()})
	s.load()
	return s
}

func TestCredentialBridge_FlowEvidenceReachesTheOTSide(t *testing.T) {
	s := bridgeRefSite(t)
	res, err := s.s.CredentialBridge(DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Bridges) != 1 {
		t.Fatalf("bridges = %+v, want one", res.Bridges)
	}
	b := res.Bridges[0]
	flow, ok := findPath(s.reach(DefaultLimits).Paths, hk("WS-ENG-1"), hk("PLC-1"))
	if !ok || len(flow.Hops[0].Refs) == 0 {
		t.Fatalf("control: no flow path with refs: %+v", flow)
	}
	want := flow.Hops[0].Refs[0].RecordSHA256
	has := func(refs []evidence.Ref) bool {
		return slices.ContainsFunc(refs, func(r evidence.Ref) bool { return r.RecordSHA256 == want })
	}
	if !has(b.OTRefs) {
		t.Errorf("OTRefs = %+v, want the FLOWS_TO record %s", b.OTRefs, want)
	}
	// With 24 IT logon references, the IT side is cut to 16 and does not
	// push out the evidence of the OT side.
	if len(b.ITRefs) != maxEdgeRefs {
		t.Errorf("len(ITRefs) = %d, want %d", len(b.ITRefs), maxEdgeRefs)
	}
	if has(b.ITRefs) {
		t.Error("control: ITRefs holds the flow record, so the two sides are not told apart")
	}
	if !slices.ContainsFunc(b.ITRefs, func(r evidence.Ref) bool { return r.RecordSHA256 != "" }) {
		t.Error("ITRefs holds no record hash")
	}
}

func TestReachOT_PathThroughUnknownPeerIsFlagged(t *testing.T) {
	// 2001:db8::99 is in no zone. WS-ENG-1 connects to it, and a logon of
	// type 10 from it lands on PLC-1: two collections share one address.
	s := newSite(t, invWS, invP1)
	s.collect("WS-ENG-1", wsEng1, map[string]string{artifactConnections: conn("192.0.2.10", "2001:db8::99", 443)})
	s.collect("PLC-1", plc1, map[string]string{artifactLogons: logon("alice", sidAlice, 10, "2001:db8::99")})
	s.load()
	p, ok := findPath(s.reach(DefaultLimits).Paths, hk("WS-ENG-1"), hk("PLC-1"))
	if !ok || len(p.Hops) != 2 {
		t.Fatalf("path = %+v (found %v), want two hops through the shared address", p, ok)
	}
	if !p.ViaUnknownPeer {
		t.Error("ViaUnknownPeer is false for a path through an unknown peer")
	}
	// Positive controls: a path through a known host is not flagged, and the
	// path that ends at the unknown peer is not flagged either.
	for _, q := range wsToPLCViaJump(t).reach(DefaultLimits).Paths {
		if q.ViaUnknownPeer {
			t.Errorf("control: %+v is flagged", q)
		}
	}
	up, ok := findPath(s.reach(DefaultLimits).UnknownPeers, hk("WS-ENG-1"), Key(LabelHost, "unknown", "2001:db8::99"))
	if !ok || up.ViaUnknownPeer {
		t.Errorf("control: the path that ends at the peer = %+v (found %v), want it not flagged", up, ok)
	}
}

func TestReachOT_PeersCappedIsSeparate(t *testing.T) {
	s := newSite(t, invWS, invP1)
	s.collect("WS-ENG-1", wsEng1, map[string]string{
		artifactConnections: conn("192.0.2.10", "2001:db8::98", 443) + conn("192.0.2.10", "2001:db8::99", 443) + conn("192.0.2.10", "198.51.100.20", 502),
	})
	s.load()
	res := s.reach(Limits{Hops: 6, Max: 1})
	if !res.PeersCapped || res.Capped || len(res.UnknownPeers) != 1 {
		t.Errorf("PeersCapped = %v, Capped = %v, peers = %d, want true, false, 1", res.PeersCapped, res.Capped, len(res.UnknownPeers))
	}
	// Positive control: without a cut neither flag is set.
	if all := s.reach(DefaultLimits); all.PeersCapped || all.Capped || len(all.UnknownPeers) != 2 {
		t.Errorf("control: PeersCapped = %v, Capped = %v, peers = %d", all.PeersCapped, all.Capped, len(all.UnknownPeers))
	}
}

func TestBlast_IgnoresFindingOfOpenCollection(t *testing.T) {
	s := newSite(t, invWS, invP1)
	s.collect("WS-ENG-1", wsEng1, map[string]string{
		artifactYaraHits: fixtureRows(t, "yarahits"), artifactConnections: conn("192.0.2.10", "198.51.100.20", 502),
	})
	s.s.afterData = func() error { return errors.New("injected stop") }
	if _, err := s.s.Load(s.input(s.refs...)); err == nil {
		t.Fatal("Load did not stop")
	}
	res, err := s.s.Blast(DefaultLimits)
	if err != nil || len(res.Paths) != 0 {
		t.Errorf("paths = %+v (err %v), want none: the finding is in an open collection", res.Paths, err)
	}
	// The open collection has no visible edge either, so the paths prove
	// little: ask for the finding itself.
	if has := s.hasFinding("WS-ENG-1"); has {
		t.Error("a finding of an open collection counts")
	}
	// Positive control: after the rerun the finding gives a path.
	s.s.afterData = nil
	s.load()
	res, err = s.s.Blast(DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := findPath(res.Paths, hk("WS-ENG-1"), hk("PLC-1")); !ok {
		t.Error("control: no blast path after the rerun")
	}
	if !s.hasFinding("WS-ENG-1") {
		t.Error("control: the finding does not count after the rerun")
	}
}

// hasFinding asks the walker of a fresh View whether a host has a finding.
func (s *site) hasFinding(assetID string) bool {
	s.t.Helper()
	w := newWalker(s.view())
	hosts, err := w.candidates()
	if err != nil {
		s.t.Fatal(err)
	}
	for _, h := range hosts {
		if h.key == hk(assetID) {
			ok, err := w.hasFinding(h)
			if err != nil {
				s.t.Fatal(err)
			}
			return ok
		}
	}
	s.t.Fatalf("no candidate %s", assetID)
	return false
}

func TestReachOT_ContradictedHostIsOT(t *testing.T) {
	// A zip that claims JUMP-1 and fails the identity check marks the
	// asset: it is OT and a target even though the inventory says IT.
	s := newSite(t, invWS, invJump)
	s.collect("WS-ENG-1", wsEng1, map[string]string{artifactConnections: conn("192.0.2.10", "203.0.113.5", 3389)})
	s.collect("JUMP-1", zipHost{"jump-1", "jump-1.corp.example", "ffffffff-0000-4000-8000-000000000000"}, nil)
	s.load()
	if _, ok := findPath(s.reach(DefaultLimits).Paths, hk("WS-ENG-1"), hk("JUMP-1")); !ok {
		t.Error("a contradicted host is not an OT target")
	}
	// The derived mark alone makes the host OT: the stored class stays IT.
	if h := s.node(LabelHost, "JUMP-1"); str(h.Properties, "class") != "IT" {
		t.Errorf("stored class = %q, want IT", str(h.Properties, "class"))
	}
	// Positive control: with the right identity it is IT and no target.
	c := newSite(t, invWS, invJump)
	c.collect("WS-ENG-1", wsEng1, map[string]string{artifactConnections: conn("192.0.2.10", "203.0.113.5", 3389)})
	c.collect("JUMP-1", jump1, nil)
	c.load()
	if _, ok := findPath(c.reach(DefaultLimits).Paths, hk("WS-ENG-1"), hk("JUMP-1")); ok {
		t.Error("control: a verified IT host is a target")
	}
}

func TestReachOT_IgnoresOpenCollection(t *testing.T) {
	s := newSite(t, invWS, invP1)
	s.collect("WS-ENG-1", wsEng1, map[string]string{artifactConnections: conn("192.0.2.10", "198.51.100.20", 502)})
	s.s.afterData = func() error { return errors.New("injected stop") }
	if _, err := s.s.Load(s.input(s.refs...)); err == nil {
		t.Fatal("Load did not stop")
	}
	res := s.reach(DefaultLimits)
	if len(res.Paths) != 0 {
		t.Errorf("paths = %+v, want none from an open collection", res.Paths)
	}
	// Positive control: after the rerun the path exists.
	s.s.afterData = nil
	s.load()
	if _, ok := findPath(s.reach(DefaultLimits).Paths, hk("WS-ENG-1"), hk("PLC-1")); !ok {
		t.Error("control: no path after the rerun")
	}
}

func TestBlast_OrdersByHopsThenCriticality(t *testing.T) {
	s := newSite(t, invWS, invJump, invP1, invP2, invP3)
	finding := map[string]string{
		artifactYaraHits:    fixtureRows(t, "yarahits"),
		artifactConnections: conn("192.0.2.10", "198.51.100.21", 443) + conn("192.0.2.10", "198.51.100.22", 443) + conn("192.0.2.10", "203.0.113.5", 3389),
	}
	s.collect("WS-ENG-1", wsEng1, finding)
	// JUMP-1 has no finding: it is no source of the blast.
	s.collect("JUMP-1", jump1, map[string]string{artifactConnections: conn("203.0.113.5", "198.51.100.20", 502)})
	s.load()
	res, err := s.s.Blast(DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range res.Paths {
		if p.Source != hk("WS-ENG-1") {
			t.Errorf("source %q has no finding", p.Source)
		}
		got = append(got, fmt.Sprintf("%s:%d", p.Target, len(p.Hops)))
	}
	// PLC-3 (critical, 1 hop), PLC-2 (not critical, 1 hop), PLC-1 (critical, 2 hops).
	want := []string{hk("PLC-3") + ":1", hk("PLC-2") + ":1", hk("PLC-1") + ":2"}
	if !slices.Equal(got, want) {
		t.Errorf("order = %v, want %v", got, want)
	}
	if limited, err := s.s.Blast(Limits{Hops: 1, Max: 1000}); err != nil || len(limited.Paths) != 2 {
		t.Errorf("with one hop: %d paths (err %v), want 2", len(limited.Paths), err)
	}
}

func TestCredentialBridge_ITAndOTLogon(t *testing.T) {
	s := newSite(t, invWS, invP1)
	s.collect("WS-ENG-1", wsEng1, map[string]string{artifactLogons: logon("alice", sidAlice, 2, "") + logon("bob", "S-1-5-21-1-2-3-1002", 2, "")})
	s.collect("PLC-1", plc1, map[string]string{artifactLogons: logon("alice", sidAlice, 2, "")})
	s.load()
	res, err := s.s.CredentialBridge(DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Bridges) != 1 {
		t.Fatalf("bridges = %+v, want one (alice)", res.Bridges)
	}
	b := res.Bridges[0]
	if b.Account != accountKey("alice", sidAlice) || !slices.Equal(b.ITHosts, []string{hk("WS-ENG-1")}) || !slices.Equal(b.OTHosts, []string{hk("PLC-1")}) {
		t.Errorf("bridge = %+v", b)
	}
	if b.Name != "alice" || b.Domain != "CORP" {
		t.Errorf("bridge account = %q in %q, want alice in CORP", b.Name, b.Domain)
	}
	if len(b.ITRefs) == 0 || len(b.OTRefs) == 0 {
		t.Errorf("the bridge holds %d IT and %d OT evidence references, want both", len(b.ITRefs), len(b.OTRefs))
	}
	// bob logged on to one IT host only, so he is no bridge: the control that
	// the query can return no bridge for an account.
	for _, br := range res.Bridges {
		if br.Account == accountKey("bob", "S-1-5-21-1-2-3-1002") {
			t.Error("an account with an IT logon only is a bridge")
		}
	}
}

func TestCredentialBridge_ViaHostThatFlowsIntoOT(t *testing.T) {
	build := func(flow string) *site {
		s := newSite(t, invWS, invP1)
		s.collect("WS-ENG-1", wsEng1, map[string]string{
			artifactLogons: logon("alice", sidAlice, 2, ""), artifactConnections: flow,
		})
		s.load()
		return s
	}
	res, err := build(conn("192.0.2.10", "198.51.100.20", 502)).s.CredentialBridge(DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Bridges) != 1 || !slices.Equal(res.Bridges[0].ITHosts, []string{hk("WS-ENG-1")}) || !slices.Equal(res.Bridges[0].OTHosts, []string{hk("PLC-1")}) {
		t.Fatalf("bridges = %+v, want alice via WS-ENG-1 into PLC-1", res.Bridges)
	}
	// Positive control: the same logon with no flow into OT is no bridge.
	res, err = build("").s.CredentialBridge(DefaultLimits)
	if err != nil || len(res.Bridges) != 0 {
		t.Errorf("control: bridges = %+v (err %v), want none", res.Bridges, err)
	}
}

func TestUndeclaredConduits_DeclaredIsSilent(t *testing.T) {
	build := func(conduit string) Result {
		s := newSite(t, invWS, invP1)
		if conduit != "" {
			s.conduits(conduit)
		}
		s.collect("WS-ENG-1", wsEng1, map[string]string{artifactConnections: conn("192.0.2.10", "198.51.100.20", 502)})
		s.load()
		res, err := s.s.UndeclaredConduits(DefaultLimits)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if res := build("it-lan,ot-cell,tcp,502,Synthetic engineering\n"); len(res.Flows) != 0 {
		t.Errorf("a declared conduit gave %+v", res.Flows)
	}
	// Positive control: the same flow with no conduit is reported, with the
	// other port declared (the match is on the port too).
	res := build("it-lan,ot-cell,tcp,443,Synthetic historian\n")
	if len(res.Flows) != 1 {
		t.Fatalf("control: flows = %+v, want one", res.Flows)
	}
	f := res.Flows[0]
	if f.From != hk("WS-ENG-1") || f.To != hk("PLC-1") || f.FromZone != "it-lan" || f.ToZone != "ot-cell" || f.Service != "tcp/502" || len(f.Refs) == 0 {
		t.Errorf("flow = %+v", f)
	}
}

func TestUndeclaredConduits_DirectionMatters(t *testing.T) {
	s := newSite(t, invWS, invP1)
	s.conduits("ot-cell,it-lan,tcp,502,Synthetic reverse\n")
	s.collect("WS-ENG-1", wsEng1, map[string]string{artifactConnections: conn("192.0.2.10", "198.51.100.20", 502)})
	s.load()
	res, err := s.s.UndeclaredConduits(DefaultLimits)
	if err != nil || len(res.Flows) != 1 {
		t.Fatalf("flows = %+v (err %v), want the forward flow reported", res.Flows, err)
	}
}

func TestUndeclaredConduits_UnknownZoneReported(t *testing.T) {
	s := newSite(t, invWS)
	s.collect("WS-ENG-1", wsEng1, map[string]string{artifactConnections: conn("192.0.2.10", "2001:db8::99", 443)})
	s.load()
	res, err := s.s.UndeclaredConduits(DefaultLimits)
	if err != nil || len(res.UnknownZoneFlows) != 1 || len(res.Flows) != 0 {
		t.Fatalf("flows = %+v, unknown-zone flows = %+v (err %v), want one unknown-zone flow", res.Flows, res.UnknownZoneFlows, err)
	}
	if f := res.UnknownZoneFlows[0]; f.ToZone != unknownZone || f.FromZone != "it-lan" {
		t.Errorf("flow = %+v, want a to zone of %q", f, unknownZone)
	}
	// Positive control: a flow inside one zone is not a crossing.
	c := newSite(t, invWS, invWS2)
	c.collect("WS-ENG-1", wsEng1, map[string]string{artifactConnections: conn("192.0.2.10", "192.0.2.11", 445)})
	c.load()
	if res, err := c.s.UndeclaredConduits(DefaultLimits); err != nil || len(res.Flows)+len(res.UnknownZoneFlows) != 0 {
		t.Errorf("control: flows = %+v (err %v), want none inside a zone", res.Flows, err)
	}
}

// Many flows to unknown peers must not push a known crossing into OT out of
// the capped list: the unknown-zone flows have their own list and cap flag,
// and the known crossings put the ones with an OT zone first.
func TestUndeclaredConduits_UnknownPeersCannotHideAnOTCrossing(t *testing.T) {
	s := newSite(t, invWS, invJump, invP1)
	ws := ""
	for i := 1; i <= 4; i++ {
		ws += conn("192.0.2.10", fmt.Sprintf("2001:db8::%d", i), 443)
	}
	ws += conn("192.0.2.10", "203.0.113.5", 3389) // it-lan to dmz: no OT zone
	s.collect("WS-ENG-1", wsEng1, map[string]string{artifactConnections: ws})
	s.collect("JUMP-1", jump1, map[string]string{artifactConnections: conn("203.0.113.5", "198.51.100.20", 502)})
	s.load()
	res, err := s.s.UndeclaredConduits(Limits{Hops: DefaultLimits.Hops, Max: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Flows) != 1 || res.Flows[0].ToZone != "ot-cell" || !res.Capped {
		t.Errorf("flows = %+v capped %v, want the dmz to ot-cell crossing first and the list capped", res.Flows, res.Capped)
	}
	if len(res.UnknownZoneFlows) != 1 || !res.UnknownZoneFlowsCapped {
		t.Errorf("unknown-zone flows = %+v capped %v, want one and capped", res.UnknownZoneFlows, res.UnknownZoneFlowsCapped)
	}
	// Control: with room for all, both lists are whole and not capped.
	all, err := s.s.UndeclaredConduits(DefaultLimits)
	if err != nil || len(all.Flows) != 2 || len(all.UnknownZoneFlows) != 4 || all.Capped || all.UnknownZoneFlowsCapped {
		t.Errorf("control: flows %d, unknown-zone %d, capped %v %v (err %v)", len(all.Flows), len(all.UnknownZoneFlows), all.Capped, all.UnknownZoneFlowsCapped, err)
	}
	if len(all.Flows) == 2 && (all.Flows[0].ToZone != "ot-cell" || all.Flows[1].ToZone != "dmz") {
		t.Errorf("control: order = %+v, want the OT crossing first", all.Flows)
	}
}

const recViewerJump = recViewer

// vulnSite holds WS-ENG-1 to JUMP-1 to PLC-1 and PLC-2. JUMP-1 has the viewer
// that matches as possible, and both PLCs have firmware that matches as
// affected. PLC-1 is critical and PLC-2 is not.
func vulnSite(t *testing.T, withBundle bool) *site {
	t.Helper()
	s := newSite(t, invWS, invJump, invP1, invP2)
	s.collect("WS-ENG-1", wsEng1, map[string]string{
		artifactConnections: conn("192.0.2.10", "203.0.113.5", 3389),
		artifactLogons:      logon("alice", sidAlice, 2, ""),
		artifactYaraHits:    fixtureRows(t, "yarahits"),
	})
	s.collect("PLC-1", plc1, map[string]string{artifactLogons: logon("alice", sidAlice, 2, "")})
	s.collect("JUMP-1", jump1, map[string]string{
		artifactConnections: conn("203.0.113.5", "198.51.100.21", 502) + conn("203.0.113.5", "198.51.100.20", 502),
		artifactSoftware:    `{"Source":"windows.programs","Publisher":"Example Software","Name":"Example Viewer","Version":"2019 R2"}` + "\n",
	})
	in := s.input(s.refs...)
	if withBundle {
		in.Bundle, _, _ = bundleFile(t, recEditor, recViewerJump, recPLC, recOther)
	}
	if _, err := s.s.Load(in); err != nil {
		t.Fatalf("Load: %v", err)
	}
	return s
}

func TestVulnerableSteppingStones_OrdersAndCarriesRemedy(t *testing.T) {
	s := vulnSite(t, true)
	res, err := s.s.VulnerableSteppingStones(DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if res.CVE.End != cve.Format || res.CVE.Commit != commitOne || res.CVE.Date == "" || res.CVE.Records != 4 {
		t.Errorf("CVE = %+v, want the commit, date and records of the bundle", res.CVE)
	}
	if len(res.Unchecked) != 0 {
		t.Errorf("Unchecked = %v, want none after a CVE pass", res.Unchecked)
	}
	var got []string
	for _, v := range res.Vulns {
		if v.Path.Source != hk("WS-ENG-1") {
			continue
		}
		got = append(got, fmt.Sprintf("%s %s %s %s %d", v.Path.Target, v.Host, v.CVE, v.Status, len(v.Path.Hops)))
	}
	// Critical target first, then affected before possible. Every path has
	// two hops: WS-ENG-1 reaches each PLC only through JUMP-1.
	want := []string{
		fmt.Sprintf("%s %s CVE-2099-0200 affected 2", hk("PLC-1"), hk("PLC-1")),
		fmt.Sprintf("%s %s CVE-2099-0101 possible 2", hk("PLC-1"), hk("JUMP-1")),
		fmt.Sprintf("%s %s CVE-2099-0200 affected 2", hk("PLC-2"), hk("PLC-2")),
		fmt.Sprintf("%s %s CVE-2099-0101 possible 2", hk("PLC-2"), hk("JUMP-1")),
	}
	if !slices.Equal(got, want) {
		t.Errorf("order:\n got %q\nwant %q", got, want)
	}
	for _, v := range res.Vulns {
		switch v.Host {
		case hk("PLC-1"), hk("PLC-2"):
			if !v.Remedy.OTFirst || !slices.Contains(v.Remedy.Patch, "Install firmware 2.2.0.") || !slices.Equal(v.Remedy.FixedIn, []string{"2.2.0"}) {
				t.Errorf("OT remedy = %+v", v.Remedy)
			}
		case hk("JUMP-1"):
			if v.Remedy.OTFirst {
				t.Errorf("IT remedy = %+v, want OTFirst false", v.Remedy)
			}
		}
	}
}

func TestVulnerableSteppingStones_NoBundleListsUnchecked(t *testing.T) {
	s := vulnSite(t, false)
	res, err := s.s.VulnerableSteppingStones(DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Vulns) != 0 {
		t.Errorf("Vulns = %+v, want none without a CVE pass", res.Vulns)
	}
	want := []string{hk("JUMP-1"), hk("PLC-1"), hk("PLC-2")}
	slices.Sort(want)
	if !slices.Equal(res.Unchecked, want) {
		t.Errorf("Unchecked = %v, want %v: no match is not a clean result", res.Unchecked, want)
	}
	if res.CVE != (cve.End{}) {
		t.Errorf("CVE = %+v, want empty without Meta", res.CVE)
	}
}

func TestCoverage_HostWithoutConnections(t *testing.T) {
	// WS-ENG-2 is in the inventory and was never collected. WS-ENG-1 was
	// collected with no connection rows. Neither has a path, and the result
	// says why.
	s := newSite(t, invWS, invWS2, invP1)
	s.collect("WS-ENG-1", wsEng1, nil)
	s.load()
	res := s.reach(DefaultLimits)
	if len(res.Paths) != 0 {
		t.Fatalf("paths = %+v, want none", res.Paths)
	}
	byKey := map[string]HostCoverage{}
	for _, c := range res.Coverage {
		byKey[c.HostKey] = c
	}
	not, ok := byKey[hk("WS-ENG-2")]
	if !ok {
		t.Fatalf("no coverage note for WS-ENG-2: %+v", res.Coverage)
	}
	if not.Collected || not.Connections || not.Verified || not.Complete || len(not.Gaps) == 0 || not.AssetID != "WS-ENG-2" {
		t.Errorf("WS-ENG-2 coverage = %+v, want not collected with a gap", not)
	}
	empty, ok := byKey[hk("WS-ENG-1")]
	if !ok || !empty.Collected || empty.Connections || !empty.Verified {
		t.Errorf("WS-ENG-1 coverage = %+v (found %v), want verified with no connections", empty, ok)
	}

	// Positive control: with connection rows the coverage says so.
	c := newSite(t, invWS, invP1)
	c.collect("WS-ENG-1", wsEng1, map[string]string{artifactConnections: conn("192.0.2.10", "198.51.100.20", 502)})
	c.load()
	for _, cov := range c.reach(DefaultLimits).Coverage {
		if cov.HostKey == hk("WS-ENG-1") && (!cov.Connections || !cov.Complete) {
			t.Errorf("control: coverage = %+v, want connections and complete", cov)
		}
	}
	// Every query carries coverage.
	for name, q := range map[string]func(Limits) (Result, error){
		"Blast": s.s.Blast, "CredentialBridge": s.s.CredentialBridge,
		"UndeclaredConduits": s.s.UndeclaredConduits, "VulnerableSteppingStones": s.s.VulnerableSteppingStones,
	} {
		r, err := q(DefaultLimits)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !slices.ContainsFunc(r.Coverage, func(c HostCoverage) bool { return c.HostKey == hk("WS-ENG-2") }) {
			t.Errorf("%s: no coverage note for the host that was never collected", name)
		}
	}
}

func TestQueries_DeterministicOrder(t *testing.T) {
	s := vulnSite(t, true)
	queries := map[string]func(Limits) (Result, error){
		"ReachOT": s.s.ReachOT, "Blast": s.s.Blast, "CredentialBridge": s.s.CredentialBridge,
		"UndeclaredConduits": s.s.UndeclaredConduits, "VulnerableSteppingStones": s.s.VulnerableSteppingStones,
	}
	for _, name := range slices.Sorted(maps.Keys(queries)) {
		first, err := queries[name](DefaultLimits)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		// An empty result would make the comparison below prove nothing.
		if len(first.Paths)+len(first.Bridges)+len(first.Flows)+len(first.Vulns) == 0 {
			t.Fatalf("%s: the result is empty, so two runs cannot differ", name)
		}
		for range 5 {
			again, err := queries[name](DefaultLimits)
			if err != nil || !reflect.DeepEqual(first, again) {
				t.Fatalf("%s: two runs differ (err %v):\n%+v\n%+v", name, err, first, again)
			}
		}
	}
	// Positive control: the comparison can fail, and the result is not empty.
	r1, err1 := s.s.ReachOT(DefaultLimits)
	r2, err2 := s.s.ReachOT(Limits{Hops: 1, Max: 1000})
	if err1 != nil || err2 != nil {
		t.Fatalf("control: %v, %v", err1, err2)
	}
	if len(r1.Paths) == 0 || reflect.DeepEqual(r1, r2) {
		t.Error("control: the check cannot tell two different results apart")
	}
}

func TestResult_HostsNamesEveryHostOfTheResult(t *testing.T) {
	// WS-ENG-1 reaches an unknown peer and PLC-1 through JUMP-1. WS-FAKE is a
	// zip that claims WS-ENG-2 and does not match the inventory.
	s := newSite(t, invWS, invWS2, invJump, invP1)
	s.collect("WS-ENG-1", wsEng1, map[string]string{
		artifactConnections: conn("192.0.2.10", "203.0.113.5", 3389) + conn("192.0.2.10", "2001:db8::99", 443),
	})
	s.collect("JUMP-1", jump1, map[string]string{artifactConnections: conn("203.0.113.5", "198.51.100.20", 502)})
	s.collect("WS-ENG-2", zipHost{"ws-fake", "ws-fake.corp.example", "1a2b3c4d-0000-4000-8000-0000000000ff"}, nil)
	s.load()
	res := s.reach(DefaultLimits)

	// Every key that the result names has a HostRef.
	var named []string
	for _, p := range append(slices.Clone(res.Paths), res.UnknownPeers...) {
		named = append(named, p.Source, p.Target)
		for _, h := range p.Hops {
			named = append(named, h.From, h.To)
		}
	}
	for _, c := range res.Coverage {
		named = append(named, c.HostKey)
	}
	for _, key := range named {
		if _, ok := res.Hosts[key]; !ok {
			t.Errorf("Hosts has no entry for %s", key)
		}
	}

	jump := res.Hosts[hk("JUMP-1")]
	if jump.AssetID != "JUMP-1" || !slices.Equal(jump.Addrs, []string{"203.0.113.5"}) || jump.Class != "IT" ||
		!slices.Equal(jump.Zones, []string{"dmz"}) || !jump.Verified {
		t.Errorf("JUMP-1 = %+v", jump)
	}
	plc := res.Hosts[hk("PLC-1")]
	if plc.Class != "OT" || !slices.Equal(plc.Zones, []string{"ot-cell"}) {
		t.Errorf("PLC-1 = %+v", plc)
	}
	peer := res.Hosts[Key(LabelHost, "unknown", "2001:db8::99")]
	if peer.AssetID != "" || !slices.Equal(peer.Addrs, []string{"2001:db8::99"}) || peer.Class != "OT" ||
		!slices.Equal(peer.Zones, []string{"unknown"}) {
		t.Errorf("unknown peer = %+v", peer)
	}
	// The claimed host: its asset ID is a claim, so Verified is false. The
	// positive control is the inventory host with the same ID, which is true.
	var claimed []HostRef
	for _, h := range res.Hosts {
		if h.AssetID == "WS-ENG-2" {
			claimed = append(claimed, h)
		}
	}
	verified := 0
	for _, h := range claimed {
		if h.Verified {
			verified++
		}
	}
	if len(claimed) != 2 || verified != 1 {
		t.Errorf("hosts with asset ID WS-ENG-2 = %+v, want one verified and one claimed", claimed)
	}
}

func TestResult_CarriesTheLimits(t *testing.T) {
	s := wsToPLCViaJump(t)
	l := Limits{Hops: 3, Max: 7}
	for name, q := range map[string]func(Limits) (Result, error){
		"ReachOT": s.s.ReachOT, "Blast": s.s.Blast, "CredentialBridge": s.s.CredentialBridge,
		"UndeclaredConduits": s.s.UndeclaredConduits, "VulnerableSteppingStones": s.s.VulnerableSteppingStones,
	} {
		res, err := q(l)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if res.Limits != l {
			t.Errorf("%s: Limits = %+v, want %+v", name, res.Limits, l)
		}
	}
}

// A vulnerability line names each matched Software node of the host: the
// inventory firmware and a collected program can match one CVE.
func TestVulnerableSteppingStones_NamesTheSoftware(t *testing.T) {
	s := newSite(t, invWS, invP1)
	s.collect("WS-ENG-1", wsEng1, wsToPLC())
	s.collect("PLC-1", plc1, map[string]string{
		artifactSoftware: `{"Source":"windows.programs","Publisher":"Example Controls","Name":"exampleplc","Version":"2.0.5"}` + "\n",
	})
	b, _, _ := bundleFile(t, recPLC)
	s.loadWith(b)
	res := s.vulns()
	if len(res.Vulns) != 1 {
		t.Fatalf("vulns = %+v, want one", res.Vulns)
	}
	want := []MatchedSoftware{
		{Source: "inventory", Vendor: "Example Controls", Name: "exampleplc", Version: "2.1.0", Status: "affected", FixedIn: []string{"2.2.0"}},
		{Source: "windows.programs", Vendor: "Example Controls", Name: "exampleplc", Version: "2.0.5", Status: "affected", FixedIn: []string{"2.2.0"}},
	}
	if got := res.Vulns[0].Software; !reflect.DeepEqual(got, want) {
		t.Errorf("software = %+v, want %+v", got, want)
	}
}

// The OT crossing comes first even when the key order would put an IT-only
// crossing first. The test takes the host with the smaller key as the source
// of the IT-only crossing, so that only the OT-first comparator can put the
// OT crossing at Flows[0].
func TestUndeclaredConduits_OTCrossingSortsFirstAgainstKeyOrder(t *testing.T) {
	type side struct {
		id, ip string
		zip    zipHost
	}
	ws, jump := side{"WS-ENG-1", "192.0.2.10", wsEng1}, side{"JUMP-1", "203.0.113.5", jump1}
	small, large := ws, jump
	if hk(jump.id) < hk(ws.id) {
		small, large = jump, ws
	}
	if hk(small.id) >= hk(large.id) {
		t.Fatal("control: the two host keys do not differ")
	}
	s := newSite(t, invWS, invJump, invP1)
	// small to large crosses it-lan and dmz: no OT zone. large to PLC-1
	// crosses into ot-cell.
	s.collect(small.id, small.zip, map[string]string{artifactConnections: conn(small.ip, large.ip, 443)})
	s.collect(large.id, large.zip, map[string]string{artifactConnections: conn(large.ip, "198.51.100.20", 502)})
	s.load()
	res, err := s.s.UndeclaredConduits(DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Flows) != 2 {
		t.Fatalf("flows = %+v, want 2", res.Flows)
	}
	if got := res.Flows[0]; got.From != hk(large.id) || got.ToZone != "ot-cell" {
		t.Errorf("Flows[0] = %+v, want the OT crossing from %s", got, large.id)
	}
	// Control: the key order alone would put the IT-only crossing first.
	if flowOrder(res.Flows[1], res.Flows[0]) >= 0 {
		t.Errorf("control: key order does not put %+v before %+v", res.Flows[1], res.Flows[0])
	}
}
