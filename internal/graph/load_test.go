package graph

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/dd0wney/graphdb/pkg/storage"

	"github.com/oit-cyber/fiach/internal/asset"
	"github.com/oit-cyber/fiach/internal/cve"
	"github.com/oit-cyber/fiach/internal/evidence"
	"github.com/oit-cyber/fiach/internal/ingest/velociraptor"
	"github.com/oit-cyber/fiach/internal/sshsig/sshsigtest"
	"github.com/oit-cyber/fiach/internal/zone"
)

const (
	wsHostID    = "9e8d7c6b-5a49-4382-8170-6f5e4d3c2b1a"
	collectorSH = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	invHeader   = "asset_id,client_id,fqdn,zone_class,critical,in_scope,host_id,ips,zone,vendor,product,firmware\n"
	invWS       = "WS-ENG-1,,ws-eng-1.corp.example,IT,no,yes," + wsHostID + ",192.0.2.10,it-lan,,,\n"
	invWS2      = "WS-ENG-2,,ws-eng-2.corp.example,IT,no,yes,,192.0.2.11,it-lan,,,\n"
	invPLC      = "PLC-1,,plc-1.plant.example,OT,yes,yes,,198.51.100.20,ot-cell,Example Controls,exampleplc,2.1.0\n"
)

// loadEnv holds one scratch graph, one evidence store and the site data.
type loadEnv struct {
	t     *testing.T
	s     *Store
	ev    *evidence.Store
	inv   *asset.Inventory
	zones *zone.Register
	// invSHA is the evidence input SHA of the inventory file, which the
	// caller of Load puts in the evidence store.
	invSHA string
}

func newLoadEnv(t *testing.T, inventoryRows ...string) *loadEnv {
	t.Helper()
	s, err := OpenEphemeral(t.TempDir(), "cust-a")
	if err != nil {
		t.Fatalf("OpenEphemeral: %v", err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	ev, err := evidence.Open(t.TempDir(), 64<<20)
	if err != nil {
		t.Fatalf("evidence.Open: %v", err)
	}
	if len(inventoryRows) == 0 {
		inventoryRows = []string{invWS, invPLC}
	}
	e := &loadEnv{t: t, s: s, ev: ev}
	e.setInventory(inventoryRows...)
	zf, err := os.Open("testdata/zones.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer zf.Close() //nolint:errcheck // read-only
	zones, err := zone.LoadZones(zf)
	if err != nil {
		t.Fatalf("LoadZones: %v", err)
	}
	e.zones = zones
	return e
}

// setInventory stores an inventory file with these rows and makes it the
// inventory of the next load.
func (e *loadEnv) setInventory(rows ...string) {
	e.t.Helper()
	invCSV := invHeader + strings.Join(rows, "")
	in, err := e.ev.Put(strings.NewReader(invCSV), collectorSH)
	if err != nil {
		e.t.Fatalf("store inventory: %v", err)
	}
	inv, rej, err := asset.Load(strings.NewReader(invCSV))
	if err != nil || len(rej) != 0 {
		e.t.Fatalf("asset.Load: rej=%v err=%v", rej, err)
	}
	e.inv, e.invSHA = inv, in.SHA256
}

func fixtureRows(t *testing.T, kind string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "ws-eng-1."+kind+".jsonl")) //nolint:gosec // a fixed test directory
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// baseRows are the fixture rows of the usual host, by artifact.
func baseRows(t *testing.T) map[string]string {
	return map[string]string{
		artifactConnections: fixtureRows(t, "connections"),
		artifactLogons:      fixtureRows(t, "logons"),
		artifactSoftware:    fixtureRows(t, "software"),
		artifactYaraHits:    "",
	}
}

type zipHost struct{ hostname, fqdn, hostID string }

var wsEng1 = zipHost{"ws-eng-1", "ws-eng-1.corp.example", wsHostID}

// buildZip builds a real-shaped offline collection. Every artifact that has
// rows gets a results file with an end row. An artifact that is absent from
// rows is requested but has no results file, which is a gap.
func buildZip(t *testing.T, h zipHost, rows map[string]string) []byte {
	t.Helper()
	names := []string{artifactConnections, artifactLogons, artifactSoftware, artifactYaraHits}
	total := 0
	var present []string
	files := []struct{ name, body string }{}
	for _, n := range names {
		r, ok := rows[n]
		if !ok {
			continue
		}
		body := r + velociraptor.EndRow
		total += strings.Count(body, "\n")
		present = append(present, n)
		files = append(files, struct{ name, body string }{"results/" + n + ".json", body})
	}
	reqJSON, err := json.Marshal(names)
	if err != nil {
		t.Fatal(err)
	}
	presJSON, err := json.Marshal(present)
	if err != nil {
		t.Fatal(err)
	}
	files = append([]struct{ name, body string }{
		{"client_info.json", fmt.Sprintf(`{"Hostname":%q,"Fqdn":%q,"HostID":%q,"OS":"windows","IsAdmin":true}`, h.hostname, h.fqdn, h.hostID)},
		{"collection_context.json", fmt.Sprintf(`{"session_id":"F.GRAPH01","request":{"artifacts":%s},"create_time":1797074254897412226,"total_collected_rows":%d,"state":2,"query_stats":[{"duration":9,"names_with_response":%s,"log_rows":2,"result_rows":%d}]}`,
			reqJSON, total, presJSON, total)},
		{"log.json", `{"_ts":1797074254,"level":"DEFAULT","message":"Starting collection\n"}` + "\n"},
	}, files...)
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, f := range files {
		fw, err := w.Create(f.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write([]byte(f.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// ref stores zip and returns the reference that Load takes.
func (e *loadEnv) ref(zipBytes []byte, assetID string) CollectionRef {
	e.t.Helper()
	in, err := e.ev.Put(bytes.NewReader(zipBytes), collectorSH)
	if err != nil {
		e.t.Fatalf("store zip: %v", err)
	}
	return CollectionRef{ZipSHA256: in.SHA256, AssetID: assetID}
}

func (e *loadEnv) input(refs ...CollectionRef) LoadInput {
	return LoadInput{Store: e.ev, Inventory: e.inv, InventorySHA256: e.invSHA, Zones: e.zones, Collections: refs, Limits: velociraptor.DefaultCollectionLimits}
}

func (e *loadEnv) load(refs ...CollectionRef) LoadSummary {
	e.t.Helper()
	sum, err := e.s.Load(e.input(refs...))
	if err != nil {
		e.t.Fatalf("Load: %v", err)
	}
	return sum
}

// loadBase loads the usual host with its fixture rows, changed by edit.
func (e *loadEnv) loadBase(edit func(map[string]string)) LoadSummary {
	e.t.Helper()
	rows := baseRows(e.t)
	if edit != nil {
		edit(rows)
	}
	return e.load(e.ref(buildZip(e.t, wsEng1, rows), "WS-ENG-1"))
}

// view takes a fresh View. A View is a snapshot, so a test that loads again
// takes another.
func (e *loadEnv) view() *View {
	e.t.Helper()
	v, err := e.s.View()
	if err != nil {
		e.t.Fatalf("View: %v", err)
	}
	return v
}

func (e *loadEnv) nodes(label string) []*storage.Node {
	e.t.Helper()
	ns, err := e.s.gs.GetNodesByLabelForTenant(e.s.tenant, label)
	if err != nil {
		e.t.Fatalf("read %s nodes: %v", label, err)
	}
	return ns
}

func (e *loadEnv) node(label string, fields ...string) *storage.Node {
	e.t.Helper()
	want := Key(label, fields...)
	for _, n := range e.nodes(label) {
		if str(n.Properties, keyProperty) == want {
			return n
		}
	}
	return nil
}

func (e *loadEnv) edges(typ string) []*storage.Edge {
	e.t.Helper()
	return e.s.gs.GetEdgesByTypeForTenant(e.s.tenant, typ)
}

func (e *loadEnv) visible(typ string) []*storage.Edge {
	e.t.Helper()
	es, err := e.view().visibleEdges(typ)
	if err != nil {
		e.t.Fatalf("visibleEdges(%s): %v", typ, err)
	}
	return es
}

func (e *loadEnv) totals() (nodes, edges int) {
	e.t.Helper()
	ns, err := e.s.gs.GetAllNodesForTenant(e.s.tenant)
	if err != nil {
		e.t.Fatal(err)
	}
	es, err := e.s.gs.GetAllEdgesForTenant(e.s.tenant)
	if err != nil {
		e.t.Fatal(err)
	}
	return len(ns), len(es)
}

func (e *loadEnv) endpoints(edge *storage.Edge) (from, to *storage.Node) {
	e.t.Helper()
	var err error
	if from, err = e.s.gs.GetNodeForTenant(edge.FromNodeID, e.s.tenant); err != nil {
		e.t.Fatal(err)
	}
	if to, err = e.s.gs.GetNodeForTenant(edge.ToNodeID, e.s.tenant); err != nil {
		e.t.Fatal(err)
	}
	return from, to
}

// coverage returns what the complete collections say about an inventory host.
func (e *loadEnv) coverage(assetID string) HostCoverageView {
	e.t.Helper()
	n := e.node(LabelHost, assetID)
	if n == nil {
		e.t.Fatalf("no Host for %s", assetID)
	}
	return e.coverageOf(n)
}

func (e *loadEnv) coverageOf(n *storage.Node) HostCoverageView {
	e.t.Helper()
	cov, err := e.view().CoverageOf(n.ID)
	if err != nil {
		e.t.Fatalf("CoverageOf: %v", err)
	}
	return cov
}

func str(p map[string]storage.Value, name string) string {
	v, ok := p[name]
	if !ok {
		return ""
	}
	s, err := v.AsString()
	if err != nil {
		return ""
	}
	return s
}

func flag(p map[string]storage.Value, name string) (val, present bool) {
	v, ok := p[name]
	if !ok {
		return false, false
	}
	b, err := v.AsBool()
	if err != nil {
		return false, false
	}
	return b, true
}

func listOf[T any](t *testing.T, p map[string]storage.Value, name string) []T {
	t.Helper()
	v, ok := p[name]
	if !ok {
		t.Fatalf("property %q is missing", name)
	}
	var out []T
	if err := json.Unmarshal(v.Data, &out); err != nil {
		t.Fatalf("property %q is not a JSON list: %v", name, err)
	}
	return out
}

func intProp(t *testing.T, p map[string]storage.Value, name string) int64 {
	t.Helper()
	v, ok := p[name]
	if !ok {
		t.Fatalf("property %q is missing", name)
	}
	n, err := v.AsInt()
	if err != nil {
		t.Fatalf("property %q: %v", name, err)
	}
	return n
}

func TestLoad_BuildsHostsZonesAndFlows(t *testing.T) {
	e := newLoadEnv(t)
	sum := e.loadBase(func(r map[string]string) {
		r[artifactLogons], r[artifactSoftware] = "", ""
	})

	if n := len(e.nodes(LabelHost)); n != 2 {
		t.Fatalf("Host nodes = %d, want 2", n)
	}
	if sum.Hosts != 2 {
		t.Errorf("summary Hosts = %d, want 2", sum.Hosts)
	}
	zones := e.edges(EdgeInZone)
	if len(zones) != 2 {
		t.Fatalf("IN_ZONE edges = %d, want 2", len(zones))
	}
	inZone := map[string]string{}
	for _, z := range zones {
		from, to := e.endpoints(z)
		inZone[str(from.Properties, "asset_id")] = str(to.Properties, "id")
	}
	if inZone["WS-ENG-1"] != "it-lan" || inZone["PLC-1"] != "ot-cell" {
		t.Errorf("zones = %v", inZone)
	}

	flows := e.visible(EdgeFlowsTo)
	if len(flows) != 1 || sum.Edges != 1 {
		t.Fatalf("FLOWS_TO edges = %d, summary %d, want 1", len(flows), sum.Edges)
	}
	from, to := e.endpoints(flows[0])
	if str(from.Properties, "asset_id") != "WS-ENG-1" || str(to.Properties, "asset_id") != "PLC-1" {
		t.Errorf("flow runs %q -> %q", str(from.Properties, "asset_id"), str(to.Properties, "asset_id"))
	}
	if got := listOf[string](t, flows[0].Properties, "services"); !slices.Equal(got, []string{"tcp/502"}) {
		t.Errorf("services = %v", got)
	}
	refs := listOf[evidence.Ref](t, flows[0].Properties, "refs")
	if len(refs) != 1 || intProp(t, flows[0].Properties, "ref_count") != 1 {
		t.Fatalf("refs = %d", len(refs))
	}
	raw, err := e.ev.Read(refs[0])
	if err != nil {
		t.Fatalf("ref does not read back: %v", err)
	}
	if !strings.Contains(string(raw), `"RemotePort":502`) {
		t.Errorf("ref bytes = %q", raw)
	}
}

func TestLoad_TwoPortsOneEdge(t *testing.T) {
	e := newLoadEnv(t)
	e.loadBase(func(r map[string]string) {
		r[artifactConnections] = `{"Proto":"tcp","LocalIP":"192.0.2.10","LocalPort":49152,"RemoteIP":"198.51.100.20","RemotePort":502,"State":"ESTABLISHED","Pid":1,"Process":"a.exe"}` + "\n" +
			`{"Proto":"tcp","LocalIP":"192.0.2.10","LocalPort":49153,"RemoteIP":"198.51.100.20","RemotePort":102,"State":"ESTABLISHED","Pid":1,"Process":"a.exe"}` + "\n"
	})
	flows := e.visible(EdgeFlowsTo)
	if len(flows) != 1 {
		t.Fatalf("FLOWS_TO edges = %d, want 1", len(flows))
	}
	if got := listOf[string](t, flows[0].Properties, "services"); !slices.Equal(got, []string{"tcp/102", "tcp/502"}) {
		t.Errorf("services = %v, want both ports sorted", got)
	}
}

func TestLoad_RemoteLogonNeedsSource(t *testing.T) {
	logonRow := func(source string) string {
		return `{"Account":"alice","Domain":"CORP","SID":"S-1-5-21-1-2-3-1001","LogonType":10,"SourceIP":"` + source + `","Time":"2026-12-12T08:30:00Z","EventID":4624}` + "\n"
	}
	t.Run("with and without source", func(t *testing.T) {
		e := newLoadEnv(t)
		e.loadBase(nil)
		remote := e.visible(EdgeRemoteLogon)
		if len(remote) != 1 {
			t.Fatalf("REMOTE_LOGON edges = %d, want 1", len(remote))
		}
		from, to := e.endpoints(remote[0])
		if str(from.Properties, "asset_id") != "PLC-1" || str(to.Properties, "asset_id") != "WS-ENG-1" {
			t.Errorf("remote logon runs %q -> %q", str(from.Properties, "asset_id"), str(to.Properties, "asset_id"))
		}
		logged := e.visible(EdgeLoggedOn)
		if len(logged) != 1 {
			t.Fatalf("LOGGED_ON edges = %d, want 1 (both rows share one account and host)", len(logged))
		}
		acct, _ := e.endpoints(logged[0])
		if acct.Labels[0] != LabelAccount || str(acct.Properties, "name") != "alice" {
			t.Errorf("LOGGED_ON starts at %v %q", acct.Labels, str(acct.Properties, "name"))
		}
		stats := listOf[map[string]any](t, logged[0].Properties, "logon_stats")
		if len(stats) != 1 || stats[0]["count"] != 2.0 {
			t.Errorf("logon_stats = %v, want one account with count 2", stats)
		}
	})
	t.Run("no source gives LOGGED_ON only", func(t *testing.T) {
		e := newLoadEnv(t)
		e.loadBase(func(r map[string]string) { r[artifactLogons] = logonRow("") })
		if n := len(e.edges(EdgeRemoteLogon)); n != 0 {
			t.Errorf("REMOTE_LOGON edges = %d, want 0", n)
		}
		if n := len(e.visible(EdgeLoggedOn)); n != 1 {
			t.Errorf("LOGGED_ON edges = %d, want 1", n)
		}
	})
}

func TestLoad_PeerKeys(t *testing.T) {
	conn := func(remote string) string {
		return `{"Proto":"tcp","LocalIP":"192.0.2.10","LocalPort":49152,"RemoteIP":"` + remote + `","RemotePort":443,"State":"ESTABLISHED","Pid":1,"Process":"a.exe"}` + "\n"
	}
	e := newLoadEnv(t)
	e.loadBase(func(r map[string]string) {
		r[artifactConnections] = conn("2001:db8::99") + conn("203.0.113.9") + conn("198.51.100.99")
	})
	cases := []struct {
		name, zone, class string
		key               string
	}{
		{"unknown peer", "unknown", "OT", Key(LabelHost, "unknown", "2001:db8::99")},
		{"peer in an IT zone prefix", "dmz", "IT", Key(LabelHost, "dmz", "203.0.113.9")},
		{"peer in an OT zone prefix", "ot-cell", "OT", Key(LabelHost, "ot-cell", "198.51.100.99")},
	}
	for _, c := range cases {
		var n *storage.Node
		for _, h := range e.nodes(LabelHost) {
			if str(h.Properties, keyProperty) == c.key {
				n = h
			}
		}
		if n == nil {
			t.Errorf("%s: no Host with key Key(Host, %s, ...)", c.name, c.zone)
			continue
		}
		if str(n.Properties, "zone") != c.zone || str(n.Properties, "class") != c.class {
			t.Errorf("%s: zone=%q class=%q, want %q %q", c.name, str(n.Properties, "zone"), str(n.Properties, "class"), c.zone, c.class)
		}
	}
	// The unknown peer sits in the unknown zone through an IN_ZONE edge.
	found := false
	for _, z := range e.edges(EdgeInZone) {
		from, to := e.endpoints(z)
		if str(from.Properties, keyProperty) == cases[0].key && str(to.Properties, "id") == "unknown" {
			found = true
		}
	}
	if !found {
		t.Error("the unknown peer has no IN_ZONE edge to the unknown zone")
	}
}

func TestLoad_UnverifiedHostIsOT(t *testing.T) {
	e := newLoadEnv(t, invWS, invWS2, invPLC)
	wrong := zipHost{wsEng1.hostname, wsEng1.fqdn, "11111111-2222-3333-4444-555555555555"}
	ref := e.ref(buildZip(t, wrong, baseRows(t)), "WS-ENG-1")
	sum := e.load(ref)

	key := Key(LabelHost, asset.CollectionHostKey(ref.ZipSHA256))
	var h *storage.Node
	for _, n := range e.nodes(LabelHost) {
		if str(n.Properties, keyProperty) == key {
			h = n
		}
	}
	if h == nil {
		t.Fatal("no Host for the unverified collection")
	}
	if cov := e.coverageOf(h); !cov.Collected || cov.Verified {
		t.Errorf("unverified host coverage = %+v, want collected and not verified", cov)
	}
	if str(h.Properties, "class") != "OT" {
		t.Errorf("class = %q, want OT", str(h.Properties, "class"))
	}
	if len(sum.Coverage) != 1 || sum.Coverage[0].Verified || sum.Coverage[0].Complete {
		t.Errorf("coverage = %+v", sum.Coverage)
	}
	// The contradicted asset keeps no collected data: its Host is the inventory one.
	if cov := e.coverage("WS-ENG-1"); cov.Collected {
		t.Error("the inventory Host took coverage from a zip that the inventory contradicts")
	}
	// The Collection records the claim and the failed check, and the View
	// derives the contradiction of the claimed asset from it.
	coll := e.node(LabelCollection, ref.ZipSHA256)
	if got := listOf[string](t, coll.Properties, "mismatches"); !slices.Equal(got, []string{asset.MismatchHostID}) {
		t.Errorf("Collection mismatches = %v, want [%s]", got, asset.MismatchHostID)
	}
	if str(coll.Properties, "claimed_id") != "WS-ENG-1" {
		t.Errorf("Collection claimed_id = %q, want WS-ENG-1", str(coll.Properties, "claimed_id"))
	}
	if cov := e.coverage("WS-ENG-1"); !cov.Contradicted || !slices.Equal(cov.Mismatches, []string{asset.MismatchHostID}) {
		t.Errorf("WS-ENG-1 coverage = %+v, want contradicted with [%s]", cov, asset.MismatchHostID)
	}
	// The Host node keeps its inventory class: the mark is not stored there.
	if claimed := e.node(LabelHost, "WS-ENG-1"); str(claimed.Properties, "class") != "IT" {
		t.Errorf("stored class = %q, want the inventory class IT", str(claimed.Properties, "class"))
	}
	// Positive control: an IT asset that no zip claimed is not contradicted.
	if cov := e.coverage("WS-ENG-2"); cov.Contradicted {
		t.Error("control: WS-ENG-2 is contradicted")
	}

	// A later load of another, verified zip keeps the mark: the contradicting
	// Collection is still complete and still claims the asset.
	e.load(e.ref(buildZip(t, wsEng1, baseRows(t)), "WS-ENG-1"))
	if cov := e.coverage("WS-ENG-1"); !cov.Contradicted {
		t.Error("a load of another zip cleared the mark")
	}

	// A second contradicting zip adds its failed check: the list is the sorted union.
	wrong2 := zipHost{wsEng1.hostname, "other.corp.example", wsHostID}
	e.load(e.ref(buildZip(t, wrong2, baseRows(t)), "WS-ENG-1"))
	want := []string{asset.MismatchFqdn, asset.MismatchHostID}
	slices.Sort(want)
	if cov := e.coverage("WS-ENG-1"); !slices.Equal(cov.Mismatches, want) {
		t.Errorf("mismatches = %v, want %v", cov.Mismatches, want)
	}

	// Positive control: the matching zip verifies the same asset and gives IT.
	e2 := newLoadEnv(t)
	e2.loadBase(nil)
	good := e2.node(LabelHost, "WS-ENG-1")
	if cov := e2.coverage("WS-ENG-1"); !cov.Verified || cov.Contradicted || str(good.Properties, "class") != "IT" {
		t.Errorf("control: verified=%v contradicted=%v class=%q, want true false IT", cov.Verified, cov.Contradicted, str(good.Properties, "class"))
	}
}

func TestLoad_ITTaggedAssetInOTZoneIsOT(t *testing.T) {
	odd := "WS-ODD,,ws-odd.corp.example,IT,no,yes,,198.51.100.77,it-lan,,,\n"
	e := newLoadEnv(t, invWS, invPLC, odd)
	e.loadBase(nil)
	h := e.node(LabelHost, "WS-ODD")
	if h == nil {
		t.Fatal("no Host for WS-ODD")
	}
	if str(h.Properties, "class") != "OT" {
		t.Errorf("class = %q, want OT: its address is in an OT zone prefix", str(h.Properties, "class"))
	}
	// Positive control: the IT-tagged asset in an IT prefix stays IT.
	if ws := e.node(LabelHost, "WS-ENG-1"); str(ws.Properties, "class") != "IT" {
		t.Errorf("control: WS-ENG-1 class = %q, want IT", str(ws.Properties, "class"))
	}
}

// bundleFile writes a signed bundle of records and returns its open handle.
func bundleFile(t testing.TB, records ...string) (*cve.Bundle, string, []byte) {
	t.Helper()
	return bundleAt(t, commitOne, records...)
}

// bundleBytes holds the file bytes of each bundle that bundleAt made, so that
// basisOf can spell out the trust key without the code under test.
var bundleBytes sync.Map // *cve.Bundle to []byte

// fileSHA256 is the hex SHA-256 of the file bytes of a bundle that bundleAt made.
func fileSHA256(b *cve.Bundle) string {
	raw, ok := bundleBytes.Load(b)
	if !ok {
		panic("fileSHA256: a bundle that bundleAt did not make")
	}
	data, isBytes := raw.([]byte)
	if !isBytes {
		panic("fileSHA256: the bundle bytes are not a byte slice")
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// basisOf spells out the trust key of a bundle and an alias file hash: the
// hex SHA-256 of the SHA-256 of the bundle file, the SHA-256 of the alias
// file (empty for none) and the matcher version, joined by 0x1f. It does not
// call the code under test.
func basisOf(b *cve.Bundle, aliasesSHA ...string) string {
	sha := ""
	if len(aliasesSHA) > 0 {
		sha = aliasesSHA[0]
	}
	sum := sha256.Sum256([]byte(fileSHA256(b) + "\x1f" + sha + "\x1f" + cve.MatcherVersion))
	return hex.EncodeToString(sum[:])
}

const (
	commitOne = "0123456789abcdef0123456789abcdef01234567"
	commitTwo = "89abcdef0123456789abcdef0123456789abcdef"
)

// bundleAt writes a signed bundle that names commit.
func bundleAt(t testing.TB, commit string, records ...string) (*cve.Bundle, string, []byte) {
	t.Helper()
	plain := strings.Join(records, "\n") + "\n" +
		fmt.Sprintf(`{"end":"fiach.cve.v1","records":%d,"commit":%q,"date":"2099-04-05T00:00:00Z","unparsed":0}`, len(records), commit) + "\n"
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	if _, err := w.Write([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "cve.jsonl.gz")
	if err := os.WriteFile(path, gz.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := cve.Open(path, sshsigtest.Sign(t, priv, cve.Namespace, gz.Bytes()), pub)
	if err != nil {
		t.Fatalf("cve.Open: %v", err)
	}
	t.Cleanup(func() {
		if err := b.Close(); err != nil {
			t.Errorf("close bundle: %v", err)
		}
	})
	bundleBytes.Store(b, gz.Bytes())
	return b, path, gz.Bytes()
}

const (
	recEditor = `{"id":"CVE-2099-0100","affected":[{"source":"cna","vendor":"Example Software","product":"Example Editor","versions":[{"version":"1.0.0","status":"affected","lessThan":"2.0.0","versionType":"semver"}]}],"solutions":["Upgrade Example Editor."],"workarounds":["Disable macros."],"references":["https://example.invalid/a"]}`
	recViewer = `{"id":"CVE-2099-0101","affected":[{"source":"cna","vendor":"Example Software","product":"Example Viewer","versions":[{"version":"1.0.0","status":"affected","lessThan":"2.0.0","versionType":"semver"}]}]}`
	recPLC    = `{"id":"CVE-2099-0200","affected":[{"source":"cna","vendor":"Example Controls","product":"exampleplc","versions":[{"version":"2.0.0","status":"affected","lessThan":"2.2.0","versionType":"semver"}]}],"solutions":["Install firmware 2.2.0."]}`
	recOther  = `{"id":"CVE-2099-0300","affected":[{"source":"cna","vendor":"Nobody","product":"nothing","versions":[{"version":"1.0.0","status":"affected","lessThan":"9.0.0","versionType":"semver"}]}]}`
)

func TestLoad_SoftwareMatchesBundle(t *testing.T) {
	e := newLoadEnv(t)
	bundle, _, _ := bundleFile(t, recEditor, recViewer, recPLC, recOther)
	in := e.input(e.ref(buildZip(t, wsEng1, baseRows(t)), "WS-ENG-1"))
	in.Bundle = bundle
	sum, err := e.s.Load(in)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !sum.CVE || sum.Vulnerabilities != 3 {
		t.Fatalf("summary CVE=%v Vulnerabilities=%d, want true 3 (the unmatched record is not stored)", sum.CVE, sum.Vulnerabilities)
	}
	if n := len(e.nodes(LabelVulnerability)); n != 3 {
		t.Errorf("Vulnerability nodes = %d, want 3", n)
	}

	type hit struct{ match, rule string }
	got := map[string]hit{} // "software name -> CVE" to match and rule
	for _, ed := range e.edges(EdgeAffectedBy) {
		from, to := e.endpoints(ed)
		var h struct {
			Match string `json:"match"`
			Rule  string `json:"rule"`
		}
		if err := json.Unmarshal(ed.Properties["match_"+basisOf(bundle)].Data, &h); err != nil {
			t.Errorf("AFFECTED_BY edge has no match for the basis of the bundle: %v", err)
		}
		got[str(from.Properties, "name")+" -> "+str(to.Properties, "id")] = hit{h.Match, h.Rule}
		if str(ed.Properties, "cve_id") != str(to.Properties, "id") {
			t.Errorf("AFFECTED_BY edge carries cve_id %q", str(ed.Properties, "cve_id"))
		}
		if str(to.Properties, "id") == "CVE-2099-0100" {
			var h struct {
				FixedIn []string `json:"fixed_in"`
			}
			if err := json.Unmarshal(ed.Properties["match_"+basisOf(bundle)].Data, &h); err != nil || !slices.Equal(h.FixedIn, []string{"2.0.0"}) {
				t.Errorf("fixed_in = %v (err %v)", h.FixedIn, err)
			}
		}
	}
	want := map[string]hit{
		"Example Editor -> CVE-2099-0100": {"affected", "name"},
		"Example Viewer -> CVE-2099-0101": {"possible", "name"}, // "2019 R2" does not compare
		"exampleplc -> CVE-2099-0200":     {"affected", "name"}, // the inventory firmware row
	}
	if len(got) != len(want) {
		t.Errorf("AFFECTED_BY = %v, want %v", got, want)
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s = %v, want %v", k, got[k], w)
		}
	}

	// The remediation text is stored for the queries.
	v := e.node(LabelVulnerability, "CVE-2099-0100")
	if v == nil {
		t.Fatal("no Vulnerability CVE-2099-0100")
	}
	var text struct {
		Solutions   []string `json:"solutions"`
		Workarounds []string `json:"workarounds"`
		References  []string `json:"references"`
	}
	if err := json.Unmarshal(v.Properties["text_"+basisOf(bundle)].Data, &text); err != nil {
		t.Fatalf("the text of the basis: %v", err)
	}
	if !slices.Equal(text.Solutions, []string{"Upgrade Example Editor."}) {
		t.Errorf("solutions = %v", text.Solutions)
	}
	if !slices.Equal(text.Workarounds, []string{"Disable macros."}) {
		t.Errorf("workarounds = %v", text.Workarounds)
	}
	if !slices.Equal(text.References, []string{"https://example.invalid/a"}) {
		t.Errorf("references = %v", text.References)
	}

	meta := e.node(LabelMeta, "cve")
	if meta == nil {
		t.Fatal("no Meta node")
	}
	if str(meta.Properties, "commit") != "0123456789abcdef0123456789abcdef01234567" || str(meta.Properties, "date") != "2099-04-05T00:00:00Z" ||
		intProp(t, meta.Properties, "records") != 4 || intProp(t, meta.Properties, "unparsed") != 0 {
		t.Errorf("Meta = %v", meta.Properties)
	}
	if want := fileSHA256(bundle); str(meta.Properties, "sha256") != want {
		t.Errorf("Meta sha256 = %q, want the SHA-256 of the bundle file", str(meta.Properties, "sha256"))
	}
}

func TestLoad_FirmwareEdgeCarriesInventoryRef(t *testing.T) {
	e := newLoadEnv(t)
	e.load()
	plc := e.node(LabelHost, "PLC-1")
	edges, err := e.view().VisibleOutgoing(plc.ID, EdgeInstalled)
	if err != nil || len(edges) != 1 {
		t.Fatalf("INSTALLED edges of PLC-1 = %d (err %v), want 1", len(edges), err)
	}
	var ref evidence.Ref
	if err := json.Unmarshal(edges[0].Properties["ref"].Data, &ref); err != nil {
		t.Fatalf("the firmware edge has no ref: %v", err)
	}
	if ref.InputSHA256 != e.invSHA {
		t.Errorf("ref input = %q, want the inventory SHA-256", ref.InputSHA256)
	}
	raw, err := e.ev.Read(ref)
	if err != nil {
		t.Fatalf("ref does not read back: %v", err)
	}
	if !strings.HasPrefix(string(raw), "PLC-1,") || strings.Contains(string(raw), "WS-ENG-1") || !strings.HasSuffix(string(raw), "2.1.0") {
		t.Errorf("ref bytes = %q, want the PLC-1 row alone", raw)
	}

	t.Run("a firmware row with no inventory hash is refused", func(t *testing.T) {
		e := newLoadEnv(t)
		in := e.input()
		in.InventorySHA256 = ""
		if _, err := e.s.Load(in); err == nil {
			t.Fatal("Load accepted a firmware row with no inventory SHA-256")
		}
		if n, ed := e.totals(); n != 0 || ed != 0 {
			t.Errorf("a refused load wrote %d nodes and %d edges", n, ed)
		}
	})
	t.Run("another stored input is refused", func(t *testing.T) {
		e := newLoadEnv(t)
		other, err := e.ev.Put(strings.NewReader("not the inventory\n"), collectorSH)
		if err != nil {
			t.Fatal(err)
		}
		in := e.input()
		in.InventorySHA256 = other.SHA256
		if _, err := e.s.Load(in); err == nil {
			t.Fatal("Load accepted a hash whose bytes are not the inventory")
		}
		if n, ed := e.totals(); n != 0 || ed != 0 {
			t.Errorf("a refused load wrote %d nodes and %d edges", n, ed)
		}
	})
	t.Run("an inventory with no firmware needs no hash", func(t *testing.T) {
		e := newLoadEnv(t, invWS)
		in := e.input()
		in.InventorySHA256 = ""
		if _, err := e.s.Load(in); err != nil {
			t.Fatalf("Load: %v", err)
		}
	})
}

// cveOf returns the trusted CVE result of the Software node of a collected
// product (source windows.programs, publisher Example Software).
func (e *loadEnv) cveOf(name, version string) CVEResult {
	e.t.Helper()
	sw := e.node(LabelSoftware, "windows.programs", "Example Software", name, version)
	if sw == nil {
		e.t.Fatalf("no Software node %s %s", name, version)
	}
	res, err := e.view().CVEResultOf(sw.ID)
	if err != nil {
		e.t.Fatalf("CVEResultOf: %v", err)
	}
	return res
}

// staleEdges counts the AFFECTED_BY edges that hold no match for the basis.
// Such an edge stays in the store and no reader trusts it.
func (e *loadEnv) staleEdges(basis string) int {
	e.t.Helper()
	n := 0
	for _, ed := range e.edges(EdgeAffectedBy) {
		if _, ok := ed.Properties["match_"+basis]; !ok {
			n++
		}
	}
	return n
}

func cveIDs(r CVEResult) []string {
	var ids []string
	for _, m := range r.Matches {
		ids = append(ids, m.CVE)
	}
	return ids
}

func TestLoad_CVEResultIsTiedToItsBundle(t *testing.T) {
	zipRows := baseRows
	t.Run("a nil bundle after a bundle leaves new software not checked", func(t *testing.T) {
		e := newLoadEnv(t)
		b1, _, _ := bundleAt(t, commitOne, recEditor, recViewer)
		in := e.input(e.ref(buildZip(t, wsEng1, zipRows(t)), "WS-ENG-1"))
		in.Bundle = b1
		if _, err := e.s.Load(in); err != nil {
			t.Fatal(err)
		}
		if r := e.cveOf("Example Editor", "1.5.0"); !r.Checked || !slices.Equal(cveIDs(r), []string{"CVE-2099-0100"}) || r.Commit != commitOne {
			t.Fatalf("control: result = %+v, want checked with CVE-2099-0100", r)
		}
		// A second zip brings new software. The load has no bundle.
		rows := zipRows(t)
		rows[artifactSoftware] = `{"Source":"windows.programs","Publisher":"Example Software","Name":"Example Newcomer","Version":"1.0.0"}` + "\n"
		e.load(e.ref(buildZip(t, wsEng1, rows), "WS-ENG-1"))
		if r := e.cveOf("Example Newcomer", "1.0.0"); r.Checked || len(r.Matches) != 0 {
			t.Errorf("new software = %+v, want not checked: no bundle ever checked it", r)
		}
		if r := e.cveOf("Example Editor", "1.5.0"); !r.Checked {
			t.Errorf("old software = %+v, want still checked against the same bundle", r)
		}
	})
	t.Run("a newer bundle re-checks the old software", func(t *testing.T) {
		e := newLoadEnv(t)
		old, _, _ := bundleAt(t, commitOne, recViewer, recOther)
		in := e.input(e.ref(buildZip(t, wsEng1, zipRows(t)), "WS-ENG-1"))
		in.Bundle = old
		if _, err := e.s.Load(in); err != nil {
			t.Fatal(err)
		}
		if r := e.cveOf("Example Editor", "1.5.0"); !r.Checked || len(r.Matches) != 0 {
			t.Fatalf("control: result = %+v, want checked with no match", r)
		}
		if r := e.cveOf("Example Viewer", "2019 R2"); !slices.Equal(cveIDs(r), []string{"CVE-2099-0101"}) {
			t.Fatalf("control: viewer = %+v", r)
		}
		// The newer bundle lists the editor and no longer lists the viewer.
		// No zip is in this load: the stored software is checked again.
		fresh, _, _ := bundleAt(t, commitTwo, recEditor, recOther)
		in = e.input()
		in.Bundle = fresh
		if _, err := e.s.Load(in); err != nil {
			t.Fatal(err)
		}
		r := e.cveOf("Example Editor", "1.5.0")
		if !r.Checked || r.Commit != commitTwo || !slices.Equal(cveIDs(r), []string{"CVE-2099-0100"}) {
			t.Errorf("editor = %+v, want CVE-2099-0100 at the new commit", r)
		}
		// The stale edge stays in the store and is never trusted.
		v := e.cveOf("Example Viewer", "2019 R2")
		if !v.Checked || len(v.Matches) != 0 {
			t.Errorf("viewer = %+v, want checked at the new commit with no match", v)
		}
		if e.staleEdges(basisOf(fresh)) == 0 {
			t.Error("control: no stale AFFECTED_BY edge is left, so the test does not show that stale edges are ignored")
		}
	})
	t.Run("a stop before Meta trusts no software for the new commit", func(t *testing.T) {
		e := newLoadEnv(t)
		b1, _, _ := bundleAt(t, commitOne, recEditor)
		in := e.input(e.ref(buildZip(t, wsEng1, zipRows(t)), "WS-ENG-1"))
		in.Bundle = b1
		if _, err := e.s.Load(in); err != nil {
			t.Fatal(err)
		}
		b2, _, _ := bundleAt(t, commitTwo, recEditor, recViewer)
		injected := errors.New("injected after the stamps")
		e.s.afterStamps = func() error { return injected }
		in.Bundle = b2
		if _, err := e.s.Load(in); !errors.Is(err, injected) {
			t.Fatalf("Load error = %v", err)
		}
		if meta := e.node(LabelMeta, "cve"); str(meta.Properties, "commit") != commitOne {
			t.Fatalf("control: Meta commit = %q, want the old commit: Meta is written last", str(meta.Properties, "commit"))
		}
		stamped := 0
		for _, sw := range e.nodes(LabelSoftware) {
			if str(sw.Properties, "cve_basis") == basisOf(b2) {
				stamped++
			}
			if r, err := e.view().CVEResultOf(sw.ID); err != nil || (r.Checked && r.Commit == commitTwo) {
				t.Errorf("software %q reads checked at the new commit before Meta: %+v (err %v)", str(sw.Properties, "name"), r, err)
			}
		}
		if stamped == 0 {
			t.Error("control: no software carries the new commit, so the stop came too early to prove anything")
		}
		// Positive control: the rerun without the stop makes them trusted.
		e.s.afterStamps = nil
		if _, err := e.s.Load(in); err != nil {
			t.Fatal(err)
		}
		if r := e.cveOf("Example Viewer", "2019 R2"); !r.Checked || r.Commit != commitTwo {
			t.Errorf("control: viewer = %+v", r)
		}
	})
	t.Run("a stop after the edges and before the stamps trusts no software", func(t *testing.T) {
		e := newLoadEnv(t, invWS)
		b1, _, _ := bundleAt(t, commitOne, recEditor, recPLC)
		in := e.input()
		in.Bundle = b1
		if _, err := e.s.Load(in); err != nil { // Meta now names commit one
			t.Fatal(err)
		}
		// A zip and a firmware row come in with no bundle: nothing checks them.
		e.setInventory(invWS, invPLC)
		e.load(e.ref(buildZip(t, wsEng1, zipRows(t)), "WS-ENG-1"))
		firmware := e.node(LabelSoftware, "inventory", "Example Controls", "exampleplc", "2.1.0")
		if r := e.cveOf("Example Editor", "1.5.0"); r.Checked {
			t.Fatalf("control: editor = %+v, want not checked before the stop", r)
		}
		if r, err := e.view().CVEResultOf(firmware.ID); err != nil || r.Checked {
			t.Fatalf("control: firmware = %+v (err %v), want not checked before the stop", r, err)
		}
		// The same bundle again, stopped after the edges: Meta would not change,
		// so a stamp written too early would make a false "checked, no CVE".
		injected := errors.New("injected after the edges")
		e.s.afterData = func() error { return injected }
		in = e.input()
		in.InventorySHA256 = e.invSHA
		in.Bundle = b1
		if _, err := e.s.Load(in); !errors.Is(err, injected) {
			t.Fatalf("Load error = %v", err)
		}
		if r := e.cveOf("Example Editor", "1.5.0"); r.Checked {
			t.Errorf("editor = %+v, want not checked: the load stopped before the stamps", r)
		}
		if r, err := e.view().CVEResultOf(firmware.ID); err != nil || r.Checked {
			t.Errorf("firmware = %+v (err %v), want not checked: the load stopped before the stamps", r, err)
		}
		// Positive control: the rerun without the stop checks both.
		e.s.afterData = nil
		if _, err := e.s.Load(in); err != nil {
			t.Fatal(err)
		}
		if r := e.cveOf("Example Editor", "1.5.0"); !r.Checked || !slices.Equal(cveIDs(r), []string{"CVE-2099-0100"}) {
			t.Errorf("control: editor = %+v", r)
		}
		if r, err := e.view().CVEResultOf(firmware.ID); err != nil || !r.Checked || !slices.Equal(cveIDs(r), []string{"CVE-2099-0200"}) {
			t.Errorf("control: firmware = %+v (err %v)", r, err)
		}
	})
	t.Run("software of an open collection is not checked", func(t *testing.T) {
		e := newLoadEnv(t)
		ref := e.ref(buildZip(t, wsEng1, zipRows(t)), "WS-ENG-1")
		injected := errors.New("injected")
		e.s.afterData = func() error { return injected }
		if _, err := e.s.Load(e.input(ref)); !errors.Is(err, injected) {
			t.Fatal(err)
		}
		e.s.afterData = nil
		b, _, _ := bundleAt(t, commitOne, recEditor, recPLC)
		in := e.input() // no collection: the open one is not read again
		in.Bundle = b
		if _, err := e.s.Load(in); err != nil {
			t.Fatal(err)
		}
		if r := e.cveOf("Example Editor", "1.5.0"); r.Checked {
			t.Errorf("editor of an open collection = %+v, want not checked", r)
		}
		// Positive control: the inventory firmware is always checked.
		plc := e.node(LabelSoftware, "inventory", "Example Controls", "exampleplc", "2.1.0")
		if r, err := e.view().CVEResultOf(plc.ID); err != nil || !r.Checked || !slices.Equal(cveIDs(r), []string{"CVE-2099-0200"}) {
			t.Errorf("control: firmware = %+v (err %v)", r, err)
		}
	})
}

// Two bundles of one commit can hold other records (a change in cve.Build).
// The basis names the bundle bytes, so the match that only the older bundle
// listed is not trusted.
func TestLoad_CVEBasisNamesTheBundleBytes(t *testing.T) {
	e := newLoadEnv(t)
	older, _, _ := bundleAt(t, commitOne, recEditor, recViewer)
	newer, _, _ := bundleAt(t, commitOne, recEditor)
	if basisOf(older) == basisOf(newer) {
		t.Fatal("control: two bundles of one commit have one basis")
	}
	in := e.input(e.ref(buildZip(t, wsEng1, baseRows(t)), "WS-ENG-1"))
	in.Bundle = older
	if _, err := e.s.Load(in); err != nil {
		t.Fatal(err)
	}
	if r := e.cveOf("Example Viewer", "2019 R2"); !slices.Equal(cveIDs(r), []string{"CVE-2099-0101"}) {
		t.Fatalf("control: viewer = %+v, want CVE-2099-0101 from the older bundle", r)
	}
	in.Bundle = newer
	if _, err := e.s.Load(in); err != nil {
		t.Fatal(err)
	}
	if r := e.cveOf("Example Viewer", "2019 R2"); !r.Checked || len(r.Matches) != 0 {
		t.Errorf("viewer = %+v, want checked with no match: the newer bundle of the same commit does not list it", r)
	}
	if e.staleEdges(basisOf(newer)) == 0 {
		t.Error("control: the older edge is gone, so the test does not show that a stale edge is ignored")
	}
}

func TestLoad_CVEBasisFollowsTheAliasTable(t *testing.T) {
	// The record names a product that only the alias table links to the
	// collected editor.
	const recAliased = `{"id":"CVE-2099-0400","affected":[{"source":"cna","vendor":"Aliased Vendor","product":"aliasedprod","versions":[{"version":"1.0.0","status":"affected","lessThan":"2.0.0","versionType":"semver"}]}]}`
	aliasFile := func(vendor string) ([]byte, *cve.Aliases) {
		raw := []byte("source,publisher,name,cve_vendor,cve_product\nwindows.programs,Example Software,Example Editor," + vendor + ",aliasedprod\n")
		a, err := cve.LoadAliases(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		return raw, a
	}
	sum := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	e := newLoadEnv(t)
	bundle, _, _ := bundleAt(t, commitOne, recAliased)
	_, aliasOne := aliasFile("Aliased Vendor")
	in := e.input(e.ref(buildZip(t, wsEng1, baseRows(t)), "WS-ENG-1"))
	in.Bundle, in.Aliases = bundle, aliasOne
	if _, err := e.s.Load(in); err != nil {
		t.Fatal(err)
	}
	if r := e.cveOf("Example Editor", "1.5.0"); !r.Checked || !slices.Equal(cveIDs(r), []string{"CVE-2099-0400"}) {
		t.Fatalf("control: editor = %+v, want CVE-2099-0400 through the alias", r)
	}
	// The same commit, and an alias table that no longer links the editor.
	rawTwo, aliasTwo := aliasFile("Other Vendor")
	in.Aliases = aliasTwo
	if _, err := e.s.Load(in); err != nil {
		t.Fatal(err)
	}
	if r := e.cveOf("Example Editor", "1.5.0"); !r.Checked || len(r.Matches) != 0 {
		t.Errorf("editor = %+v, want checked with no match: the old alias edge is stale", r)
	}
	if e.staleEdges(basisOf(bundle, sum(rawTwo))) == 0 {
		t.Error("control: the old edge is gone, so the test does not show that a stale edge is ignored")
	}
}

// A load with a newer bundle that stops before Meta must not change what the
// trusted bundle shows: the remediation text, and the edge that carries the
// match, belong to the basis that Meta names.
func TestLoad_StoppedLoadKeepsTheTrustedCVEText(t *testing.T) {
	const recEditorNew = `{"id":"CVE-2099-0100","affected":[{"source":"cna","vendor":"Example Software","product":"Example Editor","versions":[{"version":"1.0.0","status":"affected","lessThan":"3.0.0","versionType":"semver"}]}],"solutions":["Upgrade to the new build."],"workarounds":["Block the new macro."],"references":["https://example.invalid/new"]}`
	e := newLoadEnv(t)
	b1, _, _ := bundleAt(t, commitOne, recEditor)
	in := e.input(e.ref(buildZip(t, wsEng1, baseRows(t)), "WS-ENG-1"))
	in.Bundle = b1
	if _, err := e.s.Load(in); err != nil {
		t.Fatal(err)
	}
	old := e.cveOf("Example Editor", "1.5.0")
	if len(old.Matches) != 1 || old.Matches[0].Solutions[0] != "Upgrade Example Editor." || old.Matches[0].FixedIn[0] != "2.0.0" {
		t.Fatalf("control: result = %+v", old)
	}
	b2, _, _ := bundleAt(t, commitTwo, recEditorNew)
	in.Bundle = b2
	injected := errors.New("injected")
	e.s.afterData = func() error { return injected } // after the edges, before the stamps
	if _, err := e.s.Load(in); !errors.Is(err, injected) {
		t.Fatalf("Load error = %v", err)
	}
	if got := e.cveOf("Example Editor", "1.5.0"); !reflect.DeepEqual(got, old) {
		t.Errorf("trusted result after a stopped load = %+v, want the old result %+v", got, old)
	}
	// Positive control: the new text is in the store, so the check can fail.
	vuln := e.node(LabelVulnerability, "CVE-2099-0100")
	if _, ok := vuln.Properties["text_"+basisOf(b2)]; !ok {
		t.Error("control: the stopped load wrote no text for the new basis")
	}
	// The rerun moves Meta, shows the new text and drops the old basis.
	e.s.afterData = nil
	if _, err := e.s.Load(in); err != nil {
		t.Fatal(err)
	}
	got := e.cveOf("Example Editor", "1.5.0")
	if len(got.Matches) != 1 || got.Matches[0].Solutions[0] != "Upgrade to the new build." || got.Matches[0].FixedIn[0] != "3.0.0" {
		t.Errorf("after the rerun = %+v, want the new text", got)
	}
	vuln = e.node(LabelVulnerability, "CVE-2099-0100")
	if _, ok := vuln.Properties["text_"+basisOf(b1)]; ok {
		t.Error("the old basis text is still on the Vulnerability node after Meta moved")
	}
	for _, ed := range e.edges(EdgeAffectedBy) {
		if _, ok := ed.Properties["match_"+basisOf(b1)]; ok {
			t.Error("the old basis match is still on the edge after Meta moved")
		}
	}
}

func TestLoad_NoBundleWritesNoCVEData(t *testing.T) {
	e := newLoadEnv(t)
	sum := e.loadBase(nil)
	if sum.CVE {
		t.Error("summary says a CVE pass ran")
	}
	if n := len(e.nodes(LabelVulnerability)) + len(e.edges(EdgeAffectedBy)); n != 0 || e.node(LabelMeta, "cve") != nil {
		t.Errorf("CVE data written without a bundle: %d items, CVE Meta %v", n, e.node(LabelMeta, "cve") != nil)
	}
	// The software and the firmware are still stored.
	if len(e.nodes(LabelSoftware)) != 3 {
		t.Errorf("Software nodes = %d, want 3 (two collected, one firmware)", len(e.nodes(LabelSoftware)))
	}
}

func TestLoad_BundleErrorWritesNothing(t *testing.T) {
	e := newLoadEnv(t)
	bundle, path, original := bundleFile(t, recEditor, recPLC)
	// A changed gzip modification time leaves every record readable but
	// changes the digest, which Each finds only at the end, after it called
	// back with every record.
	changed := bytes.Clone(original)
	changed[4] = 1
	if err := os.WriteFile(path, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	in := e.input(e.ref(buildZip(t, wsEng1, baseRows(t)), "WS-ENG-1"))
	in.Bundle = bundle
	_, err := e.s.Load(in)
	if !errors.Is(err, cve.ErrDigest) {
		t.Fatalf("Load error = %v, want cve.ErrDigest", err)
	}
	if n, ed := e.totals(); n != 0 || ed != 0 {
		t.Fatalf("a failed bundle left %d nodes and %d edges, want none", n, ed)
	}

	// Positive control: with the original bytes back, the same load writes them.
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Load(in); err != nil {
		t.Fatalf("control Load: %v", err)
	}
	if e.node(LabelMeta, "cve") == nil || len(e.edges(EdgeAffectedBy)) == 0 {
		t.Error("control: the intact bundle wrote no Meta node or no AFFECTED_BY edge")
	}
}

func TestLoad_FindingsMarkHost(t *testing.T) {
	e := newLoadEnv(t)
	e.loadBase(func(r map[string]string) { r[artifactYaraHits] = fixtureRows(t, "yarahits") })
	cov := e.coverage("WS-ENG-1")
	if len(cov.FindingIDs) != 1 || len(cov.FindingIDs[0]) != 64 {
		t.Errorf("finding IDs = %v", cov.FindingIDs)
	}
	// Host nodes hold no coverage and no finding flags: a later collection
	// would overwrite them.
	h := e.node(LabelHost, "WS-ENG-1")
	for _, name := range []string{"has_finding", "finding_ids", "complete", "verified", "has_connections", "gaps", "collected"} {
		if _, ok := h.Properties[name]; ok {
			t.Errorf("Host holds %q", name)
		}
	}
	// Positive control: the Collection node holds them.
	coll := e.nodes(LabelCollection)[0]
	if ids := listOf[string](t, coll.Properties, "finding_ids"); len(ids) != 1 {
		t.Errorf("Collection finding_ids = %v", ids)
	}

	// Positive control: a collection with no hits has no finding.
	e2 := newLoadEnv(t)
	e2.loadBase(nil)
	if cov := e2.coverage("WS-ENG-1"); !cov.Collected || len(cov.FindingIDs) != 0 {
		t.Errorf("control: coverage = %+v, want collected with no finding", cov)
	}
}

// loadTwo loads two verified zips for WS-ENG-1: A with a YARA hit and B with
// no YaraHits artifact, in two loads.
func loadTwoCollections(t *testing.T) *loadEnv {
	t.Helper()
	e := newLoadEnv(t)
	withHit := baseRows(t)
	withHit[artifactYaraHits] = fixtureRows(t, "yarahits")
	noYara := baseRows(t)
	delete(noYara, artifactYaraHits)
	e.load(e.ref(buildZip(t, wsEng1, withHit), "WS-ENG-1"))
	e.load(e.ref(buildZip(t, wsEng1, noYara), "WS-ENG-1"))
	return e
}

func TestLoad_TwoCollectionsOneHost(t *testing.T) {
	e := loadTwoCollections(t)
	cov := e.coverage("WS-ENG-1")
	if len(cov.FindingIDs) != 1 {
		t.Errorf("finding IDs = %v, want the finding of collection A to survive collection B", cov.FindingIDs)
	}
	if len(cov.Collections) != 2 {
		t.Fatalf("collections = %d, want 2", len(cov.Collections))
	}
	gapsByKey := map[string][]string{}
	for _, c := range cov.Collections {
		gapsByKey[c.CollectionKey] = c.Gaps
	}
	gapped := 0
	for _, g := range gapsByKey {
		if len(g) > 0 {
			gapped++
		}
	}
	if gapped != 1 {
		t.Errorf("collections with gaps = %d, want 1 (B has no YaraHits artifact): %v", gapped, gapsByKey)
	}
	if !cov.Connections || !cov.Logons || !cov.Software || !cov.Complete {
		t.Errorf("coverage = %+v, want the OR of the collections", cov)
	}
}

func TestLoad_StopBeforeCompleteReadsAsNotCollected(t *testing.T) {
	injected := errors.New("injected after the data writes")
	rows := func(t *testing.T) map[string]string {
		r := baseRows(t)
		r[artifactYaraHits] = fixtureRows(t, "yarahits")
		return r
	}
	t.Run("first load stops", func(t *testing.T) {
		e := newLoadEnv(t)
		ref := e.ref(buildZip(t, wsEng1, rows(t)), "WS-ENG-1")
		e.s.afterData = func() error { return injected }
		if _, err := e.s.Load(e.input(ref)); !errors.Is(err, injected) {
			t.Fatalf("Load error = %v", err)
		}
		if cov := e.coverage("WS-ENG-1"); cov.Collected || len(cov.FindingIDs) != 0 || len(cov.Collections) != 0 {
			t.Errorf("coverage = %+v, want not collected", cov)
		}
		// Positive control: the same load without the stop reads as collected.
		e.s.afterData = nil
		e.load(ref)
		if cov := e.coverage("WS-ENG-1"); !cov.Collected || len(cov.FindingIDs) != 1 {
			t.Errorf("control: coverage = %+v", cov)
		}
	})
	t.Run("rerun of a complete zip stops", func(t *testing.T) {
		e := newLoadEnv(t)
		ref := e.ref(buildZip(t, wsEng1, rows(t)), "WS-ENG-1")
		e.load(ref)
		if cov := e.coverage("WS-ENG-1"); !cov.Collected || !cov.Complete {
			t.Fatalf("control: coverage = %+v, want collected and complete", cov)
		}
		e.s.afterData = func() error { return injected }
		if _, err := e.s.Load(e.input(ref)); !errors.Is(err, injected) {
			t.Fatalf("Load error = %v", err)
		}
		if cov := e.coverage("WS-ENG-1"); cov.Collected || cov.Complete || len(cov.FindingIDs) != 0 {
			t.Errorf("coverage = %+v, want not collected: the old coverage must not outlive the open collection", cov)
		}
	})
}

func TestLoad_RawEdgeCarriesPartsOnly(t *testing.T) {
	e := newLoadEnv(t)
	e.loadBase(nil)
	raw := e.edges(EdgeFlowsTo)
	if len(raw) != 1 {
		t.Fatalf("FLOWS_TO edges = %d", len(raw))
	}
	if _, ok := raw[0].Properties[partsProp]; !ok {
		t.Error("raw edge has no parts")
	}
	for _, name := range []string{"services", "service_stats", "refs", "ref_count", "accounts", "logon_stats"} {
		if _, ok := raw[0].Properties[name]; ok {
			t.Errorf("raw edge stores %q: it would show data of an open collection", name)
		}
	}
	// Positive control: the visible view derives them.
	if got := e.visible(EdgeFlowsTo)[0]; len(listOf[string](t, got.Properties, "services")) != 1 {
		t.Error("control: the visible view has no services")
	}
}

func TestLoad_TwoCollectionsOnOneEdge(t *testing.T) {
	e := newLoadEnv(t)
	a := baseRows(t)
	b := baseRows(t)
	b[artifactSoftware] = "" // another zip, same connection row
	e.load(e.ref(buildZip(t, wsEng1, a), "WS-ENG-1"), e.ref(buildZip(t, wsEng1, b), "WS-ENG-1"))
	flows := e.visible(EdgeFlowsTo)
	if len(flows) != 1 {
		t.Fatalf("FLOWS_TO edges = %d, want 1", len(flows))
	}
	if n := intProp(t, flows[0].Properties, "ref_count"); n != 2 {
		t.Errorf("ref_count = %d, want 2 (one row from each collection)", n)
	}
	var parts map[string]any
	if err := json.Unmarshal(e.edges(EdgeFlowsTo)[0].Properties[partsProp].Data, &parts); err != nil || len(parts) != 2 {
		t.Errorf("parts = %d (err %v), want 2", len(parts), err)
	}
}

func TestLoad_RerunSameZipKeepsCounts(t *testing.T) {
	e := newLoadEnv(t)
	bundle, _, _ := bundleFile(t, recEditor, recPLC)
	in := e.input(e.ref(buildZip(t, wsEng1, baseRows(t)), "WS-ENG-1"))
	in.Bundle = bundle
	if _, err := e.s.Load(in); err != nil {
		t.Fatal(err)
	}
	n1, ed1 := e.totals()
	before := e.visible(EdgeFlowsTo)[0]
	if _, err := e.s.Load(in); err != nil {
		t.Fatal(err)
	}
	n2, ed2 := e.totals()
	if n1 != n2 || ed1 != ed2 {
		t.Fatalf("counts changed on rerun: nodes %d -> %d, edges %d -> %d", n1, n2, ed1, ed2)
	}
	if n1 == 0 || ed1 == 0 {
		t.Fatal("the control load wrote nothing")
	}
	after := e.visible(EdgeFlowsTo)[0]
	for _, name := range []string{"service_stats", "ref_count", "services"} {
		if !bytes.Equal(before.Properties[name].Data, after.Properties[name].Data) {
			t.Errorf("%s changed on rerun: %s -> %s", name, before.Properties[name].Data, after.Properties[name].Data)
		}
	}
	if len(e.nodes(LabelCollection)) != 1 {
		t.Errorf("Collection nodes = %d, want 1", len(e.nodes(LabelCollection)))
	}
}

// reachable walks the visible FLOWS_TO and REMOTE_LOGON edges from a node
// and returns the node IDs that it reaches, as Task 11 does.
func (e *loadEnv) reachable(start uint64) map[uint64]bool {
	e.t.Helper()
	seen := map[uint64]bool{start: true}
	queue := []uint64{start}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		out, err := e.view().VisibleOutgoing(id, EdgeFlowsTo, EdgeRemoteLogon)
		if err != nil {
			e.t.Fatalf("VisibleOutgoing: %v", err)
		}
		for _, ed := range out {
			if !seen[ed.ToNodeID] {
				seen[ed.ToNodeID] = true
				queue = append(queue, ed.ToNodeID)
			}
		}
	}
	return seen
}

func TestLoad_OpenCollectionIsIgnored(t *testing.T) {
	e := newLoadEnv(t)
	rows := baseRows(t)
	// A peer that no inventory row or zone prefix holds: only this
	// collection's flow leads to it.
	rows[artifactConnections] += `{"Proto":"tcp","LocalIP":"192.0.2.10","LocalPort":49200,"RemoteIP":"2001:db8::99","RemotePort":443,"State":"ESTABLISHED","Pid":1,"Process":"a.exe"}` + "\n"
	ref := e.ref(buildZip(t, wsEng1, rows), "WS-ENG-1")
	injected := errors.New("injected after the data writes")
	e.s.afterData = func() error { return injected }
	if _, err := e.s.Load(e.input(ref)); !errors.Is(err, injected) {
		t.Fatalf("Load error = %v, want the injected error", err)
	}
	coll := e.nodes(LabelCollection)
	if len(coll) != 1 || str(coll[0].Properties, "status") != "open" {
		t.Fatalf("Collection nodes after the failure = %v, want one open", coll)
	}
	if n := len(e.edges(EdgeFlowsTo)); n == 0 {
		t.Fatal("control: the data writes did not run before the failure, so the test proves nothing")
	}
	if n := len(e.visible(EdgeFlowsTo)); n != 0 {
		t.Errorf("visible FLOWS_TO edges = %d, want 0 from an open collection", n)
	}
	ws := e.node(LabelHost, "WS-ENG-1")
	peer := e.node(LabelHost, "unknown", "2001:db8::99")
	if peer == nil {
		t.Fatal("control: the data writes did not write the peer Host")
	}
	if got := e.reachable(ws.ID); got[peer.ID] || len(got) != 1 {
		t.Errorf("reachable from WS-ENG-1 = %v, want only itself: the peer Host of an open collection is not reachable", got)
	}
	if cov := e.coverageOf(ws); cov.Collected || cov.Connections {
		t.Errorf("coverage of an open collection counted: %+v", cov)
	}

	e.s.afterData = nil
	e.load(ref)
	coll = e.nodes(LabelCollection)
	if len(coll) != 1 || str(coll[0].Properties, "status") != "complete" {
		t.Fatalf("Collection nodes after the rerun = %v, want one complete", coll)
	}
	if n := len(e.visible(EdgeFlowsTo)); n != 2 {
		t.Errorf("visible FLOWS_TO edges after the rerun = %d, want 2", n)
	}
	if got := e.reachable(ws.ID); !got[peer.ID] {
		t.Errorf("control: after the rerun the peer is not reachable: %v", got)
	}
}

func TestLoad_RefsCappedAt16(t *testing.T) {
	var rows strings.Builder
	for i := range 20 {
		fmt.Fprintf(&rows, `{"Proto":"tcp","LocalIP":"192.0.2.10","LocalPort":%d,"RemoteIP":"198.51.100.20","RemotePort":502,"State":"ESTABLISHED","Pid":1,"Process":"a.exe"}`+"\n", 50000+i)
	}
	e := newLoadEnv(t)
	e.loadBase(func(r map[string]string) { r[artifactConnections] = rows.String() })
	flows := e.visible(EdgeFlowsTo)
	if len(flows) != 1 {
		t.Fatalf("FLOWS_TO edges = %d, want 1", len(flows))
	}
	refs := listOf[evidence.Ref](t, flows[0].Properties, "refs")
	if len(refs) != 16 || intProp(t, flows[0].Properties, "ref_count") != 20 {
		t.Fatalf("refs = %d, ref_count = %d, want 16 and 20", len(refs), intProp(t, flows[0].Properties, "ref_count"))
	}
	for i, r := range refs {
		if r.Line != int64(i+1) {
			t.Errorf("ref %d is line %d: the first 16 rows must be kept in file order", i, r.Line)
		}
		if _, err := e.ev.Read(r); err != nil {
			t.Errorf("ref %d does not read back: %v", i, err)
		}
	}
}

func TestLoad_FlowDirectionFollowsListeners(t *testing.T) {
	listener := `{"Proto":"tcp","LocalIP":"0.0.0.0","LocalPort":445,"RemoteIP":"0.0.0.0","RemotePort":0,"State":"LISTEN","Pid":4,"Process":"System"}` + "\n"
	inbound := `{"Proto":"tcp","LocalIP":"192.0.2.10","LocalPort":445,"RemoteIP":"198.51.100.20","RemotePort":51000,"State":"ESTABLISHED","Pid":4,"Process":"System"}` + "\n"
	loopback := `{"Proto":"tcp","LocalIP":"127.0.0.1","LocalPort":49000,"RemoteIP":"127.0.0.1","RemotePort":8080,"State":"ESTABLISHED","Pid":9,"Process":"a.exe"}` + "\n"

	e := newLoadEnv(t)
	sum := e.loadBase(func(r map[string]string) { r[artifactConnections] = listener + inbound + loopback })
	flows := e.visible(EdgeFlowsTo)
	if len(flows) != 1 {
		t.Fatalf("FLOWS_TO edges = %d, want 1", len(flows))
	}
	from, to := e.endpoints(flows[0])
	if str(from.Properties, "asset_id") != "PLC-1" || str(to.Properties, "asset_id") != "WS-ENG-1" {
		t.Errorf("inbound flow runs %q -> %q, want PLC-1 -> WS-ENG-1", str(from.Properties, "asset_id"), str(to.Properties, "asset_id"))
	}
	if got := listOf[string](t, flows[0].Properties, "services"); !slices.Equal(got, []string{"tcp/445"}) {
		t.Errorf("services = %v, want the local listening port", got)
	}
	if sum.SkippedPeers != 1 {
		t.Errorf("SkippedPeers = %d, want 1 (the loopback row)", sum.SkippedPeers)
	}

	// Positive control: with no listener row the same row flows outward.
	e2 := newLoadEnv(t)
	e2.loadBase(func(r map[string]string) { r[artifactConnections] = inbound })
	out := e2.visible(EdgeFlowsTo)
	from, _ = e2.endpoints(out[0])
	if str(from.Properties, "asset_id") != "WS-ENG-1" {
		t.Errorf("control: flow starts at %q, want WS-ENG-1", str(from.Properties, "asset_id"))
	}
	if got := listOf[string](t, out[0].Properties, "services"); !slices.Equal(got, []string{"tcp/51000"}) {
		t.Errorf("control: services = %v", got)
	}
}

func TestLoad_HostileNamesStoredByteExact(t *testing.T) {
	const rlo = "evil\u202etxt.exe"
	e := newLoadEnv(t)
	e.loadBase(func(r map[string]string) {
		r[artifactConnections] = `{"Proto":"tcp","LocalIP":"192.0.2.10","LocalPort":49152,"RemoteIP":"198.51.100.20","RemotePort":502,"State":"ESTABLISHED","Pid":1,"Process":"evil\u202Etxt.exe"}` + "\n"
		r[artifactLogons] = `{"Account":"adm\u202Ein","Domain":"CORP","SID":"","LogonType":2,"SourceIP":"","Time":"2026-12-12T09:00:00Z","EventID":4624}` + "\n"
		r[artifactSoftware] = `{"Source":"windows.programs","Publisher":"","Name":"Tool\u202Eexe","Version":"1.0"}` + "\n"
	})
	stats := listOf[map[string]any](t, e.visible(EdgeFlowsTo)[0].Properties, "service_stats")
	procs, ok := stats[0]["processes"].([]any)
	if !ok || len(procs) != 1 || procs[0] != rlo {
		t.Errorf("processes = %q, want the exact name", procs)
	}
	if a := e.node(LabelAccount, "CORP", "adm\u202ein", ""); a == nil || str(a.Properties, "name") != "adm\u202ein" {
		t.Errorf("Account node missing or its name changed: %v", a)
	}
	if s := e.node(LabelSoftware, "windows.programs", "", "Tool\u202eexe", "1.0"); s == nil || str(s.Properties, "name") != "Tool\u202eexe" {
		t.Errorf("Software node missing or its name changed: %v", s)
	}
}

func TestLoad_CoverageStoredOnCollection(t *testing.T) {
	t.Run("empty connections with an end row", func(t *testing.T) {
		e := newLoadEnv(t)
		sum := e.loadBase(func(r map[string]string) { r[artifactConnections] = "" })
		c := sum.Coverage[0]
		if !c.Verified || !c.Complete || c.Connections || !c.Logons || !c.Software || len(c.Gaps) != 0 {
			t.Errorf("coverage = %+v", c)
		}
		coll := e.nodes(LabelCollection)[0]
		if v, ok := flag(coll.Properties, "has_connections"); !ok || v {
			t.Errorf("has_connections = %v (present %v), want false", v, ok)
		}
		if v, _ := flag(coll.Properties, "complete"); !v {
			t.Error("complete = false, want true")
		}
		if cov := e.coverage("WS-ENG-1"); cov.Connections || !cov.Complete {
			t.Errorf("host coverage = %+v", cov)
		}
	})
	t.Run("missing connections artifact", func(t *testing.T) {
		e := newLoadEnv(t)
		sum := e.loadBase(func(r map[string]string) { delete(r, artifactConnections) })
		c := sum.Coverage[0]
		if c.Complete || c.Connections || len(c.Gaps) == 0 {
			t.Errorf("coverage = %+v, want incomplete with a gap", c)
		}
		cov := e.coverage("WS-ENG-1")
		if len(cov.Collections) != 1 || len(cov.Collections[0].Gaps) == 0 {
			t.Errorf("the host view keeps no gaps with the collection key: %+v", cov)
		}
	})
	t.Run("rejected rows make the host incomplete", func(t *testing.T) {
		e := newLoadEnv(t)
		sum := e.loadBase(func(r map[string]string) { r[artifactConnections] += "not json\n" })
		if len(sum.Rejected) != 1 || sum.Rejected[0].Artifact != artifactConnections || sum.Rejected[0].Line != 2 {
			t.Fatalf("Rejected = %+v", sum.Rejected)
		}
		if sum.Coverage[0].Complete {
			t.Error("coverage is complete with a rejected row")
		}
		// The rejected row is counted once, though the connections are read twice.
	})
}

const conduitRows = "from_zone,to_zone,protocol,port,description\n" +
	"it-lan,ot-cell,tcp,443,Synthetic historian sync\n" +
	"it-lan,ot-cell,tcp,102,Synthetic engineering\n" +
	"ot-cell,it-lan,udp,514,Synthetic log feed\n" +
	"dmz,ot-cell,tcp,80,Synthetic second source into one zone\n"

// conduitServices returns the CONDUIT edges as "from -> to" to services.
func (e *loadEnv) conduitServices() map[string][]string {
	e.t.Helper()
	got := map[string][]string{}
	for _, ed := range e.edges(EdgeConduit) {
		from, to := e.endpoints(ed)
		got[str(from.Properties, "id")+" -> "+str(to.Properties, "id")] = listOf[string](e.t, ed.Properties, "services")
	}
	return got
}

func TestLoad_ConduitsAndZonesInStore(t *testing.T) {
	e := newLoadEnv(t)
	if err := e.zones.LoadConduits(strings.NewReader(conduitRows)); err != nil {
		t.Fatal(err)
	}
	// No collection: the register is not per collection, so a load with none
	// still writes it.
	e.load()

	classes := map[string]string{}
	for _, z := range e.nodes(LabelZone) {
		classes[str(z.Properties, "id")] = str(z.Properties, "class")
	}
	if want := map[string]string{"it-lan": "IT", "ot-cell": "OT", "dmz": "IT"}; fmt.Sprint(classes) != fmt.Sprint(want) {
		t.Errorf("Zone nodes = %v, want every register zone: %v", classes, want)
	}
	want := map[string][]string{
		"it-lan -> ot-cell": {"tcp/102", "tcp/443"},
		"ot-cell -> it-lan": {"udp/514"},
		"dmz -> ot-cell":    {"tcp/80"},
	}
	if got := e.conduitServices(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("CONDUIT edges = %v, want %v", got, want)
	}

	// A load replaces the whole conduit set: a conduit that the register no
	// longer holds leaves the store.
	reg, err := zone.LoadZones(strings.NewReader(fixtureZones(t)))
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.LoadConduits(strings.NewReader("from_zone,to_zone,protocol,port,description\nit-lan,ot-cell,tcp,443,Synthetic historian sync\n")); err != nil {
		t.Fatal(err)
	}
	in := e.input()
	in.Zones = reg
	if _, err := e.s.Load(in); err != nil {
		t.Fatal(err)
	}
	want = map[string][]string{"it-lan -> ot-cell": {"tcp/443"}}
	if got := e.conduitServices(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("CONDUIT edges after a smaller register = %v, want %v", got, want)
	}

	// A register with no conduit clears them all.
	in.Zones, err = zone.LoadZones(strings.NewReader(fixtureZones(t)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Load(in); err != nil {
		t.Fatal(err)
	}
	if got := e.conduitServices(); len(got) != 0 {
		t.Errorf("CONDUIT edges after a register with none = %v", got)
	}
}

func fixtureZones(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("testdata/zones.csv")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestLoad_UnspecifiedRemoteIsCountedAsSkipped(t *testing.T) {
	// A UDP row with no state and an unspecified remote is not a listener
	// row: it gives no edge and the summary counts it.
	udp := `{"Proto":"udp","LocalIP":"192.0.2.10","LocalPort":5353,"RemoteIP":"0.0.0.0","RemotePort":0,"State":"","Pid":2,"Process":"mdns.exe"}` + "\n"
	listen := `{"Proto":"tcp","LocalIP":"0.0.0.0","LocalPort":445,"RemoteIP":"0.0.0.0","RemotePort":0,"State":"LISTEN","Pid":4,"Process":"System"}` + "\n"
	e := newLoadEnv(t)
	sum := e.loadBase(func(r map[string]string) { r[artifactConnections] = udp + listen })
	if sum.SkippedPeers != 1 {
		t.Errorf("SkippedPeers = %d, want 1 (the UDP row, not the LISTEN row)", sum.SkippedPeers)
	}
	if n := len(e.visible(EdgeFlowsTo)); n != 0 {
		t.Errorf("FLOWS_TO edges = %d, want 0", n)
	}
	// Positive control: the LISTEN row alone counts nothing.
	e2 := newLoadEnv(t)
	if sum := e2.loadBase(func(r map[string]string) { r[artifactConnections] = listen }); sum.SkippedPeers != 0 {
		t.Errorf("control: SkippedPeers = %d, want 0", sum.SkippedPeers)
	}
}

func TestLoad_PeerAndUnverifiedHostsAreOutOfScope(t *testing.T) {
	e := newLoadEnv(t)
	conn := func(remote string) string {
		return `{"Proto":"tcp","LocalIP":"192.0.2.10","LocalPort":49152,"RemoteIP":"` + remote + `","RemotePort":443,"State":"ESTABLISHED","Pid":1,"Process":"a.exe"}` + "\n"
	}
	rows := baseRows(t)
	rows[artifactConnections] = conn("2001:db8::99") + conn("203.0.113.9") + conn("198.51.100.99")
	wrong := zipHost{wsEng1.hostname, wsEng1.fqdn, "11111111-2222-3333-4444-555555555555"}
	ref := e.ref(buildZip(t, wrong, rows), "WS-ENG-1")
	e.load(ref)
	hosts := []*storage.Node{
		e.node(LabelHost, "unknown", "2001:db8::99"),
		e.node(LabelHost, "dmz", "203.0.113.9"),
		e.node(LabelHost, "ot-cell", "198.51.100.99"),
		e.node(LabelHost, asset.CollectionHostKey(ref.ZipSHA256)),
	}
	for i, h := range hosts {
		if h == nil {
			t.Fatalf("host %d is missing", i)
		}
		if v, ok := flag(h.Properties, "in_scope"); !ok || v {
			t.Errorf("host %d: in_scope = %v (present %v), want false: the inventory does not hold it", i, v, ok)
		}
	}
	// Positive control: an inventory host keeps the inventory's scope.
	if v, ok := flag(e.node(LabelHost, "PLC-1").Properties, "in_scope"); !ok || !v {
		t.Errorf("control: PLC-1 in_scope = %v (present %v), want true", v, ok)
	}
}

func TestLoad_OnEncryptedStore(t *testing.T) {
	e := newLoadEnv(t)
	dir := filepath.Join(t.TempDir(), "graph")
	key := testKey(9)
	s, err := Open(dir, key, "cust-a")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	e.s = s
	bundle, _, _ := bundleFile(t, recEditor, recPLC)
	rows := baseRows(t)
	rows[artifactYaraHits] = fixtureRows(t, "yarahits")
	in := e.input(e.ref(buildZip(t, wsEng1, rows), "WS-ENG-1"))
	in.Bundle = bundle
	if _, err := s.Load(in); err != nil {
		t.Fatalf("Load: %v", err)
	}
	n1, ed1 := e.totals()
	if _, err := s.Load(in); err != nil {
		t.Fatalf("rerun: %v", err)
	}
	if n2, ed2 := e.totals(); n1 != n2 || ed1 != ed2 || n1 == 0 {
		t.Fatalf("counts changed on rerun: nodes %d -> %d, edges %d -> %d", n1, n2, ed1, ed2)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Reopen: what the load wrote is what a later query reads.
	s, err = Open(dir, key, "cust-a")
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	e.s = s
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	})
	if cov := e.coverage("WS-ENG-1"); !cov.Collected || len(cov.FindingIDs) != 1 {
		t.Errorf("coverage after reopen = %+v", cov)
	}
	if n := len(e.visible(EdgeFlowsTo)); n != 1 {
		t.Errorf("visible FLOWS_TO edges after reopen = %d, want 1", n)
	}
	if r := e.cveOf("Example Editor", "1.5.0"); !r.Checked || !slices.Equal(cveIDs(r), []string{"CVE-2099-0100"}) {
		t.Errorf("CVE result after reopen = %+v", r)
	}
}

func TestLoad_RefusesBadInput(t *testing.T) {
	e := newLoadEnv(t)
	in := e.input(CollectionRef{ZipSHA256: "not-a-hash", AssetID: "WS-ENG-1"})
	if _, err := e.s.Load(in); err == nil {
		t.Error("a bad zip hash was accepted")
	}
	in = e.input()
	in.Store = nil
	if _, err := e.s.Load(in); err == nil {
		t.Error("a nil evidence store was accepted")
	}
	if n, ed := e.totals(); n != 0 || ed != 0 {
		t.Errorf("a refused load wrote %d nodes and %d edges", n, ed)
	}
}

func TestLoad_RefusesTheSameZipTwice(t *testing.T) {
	e := newLoadEnv(t)
	ref := e.ref(buildZip(t, wsEng1, baseRows(t)), "WS-ENG-1")
	if _, err := e.s.Load(e.input(ref, ref)); err == nil {
		t.Fatal("the same zip twice was accepted: its rows count twice in one part")
	}
	if n, ed := e.totals(); n != 0 || ed != 0 {
		t.Errorf("a refused load wrote %d nodes and %d edges", n, ed)
	}
	// Positive control: two different zips are accepted.
	other := baseRows(t)
	other[artifactSoftware] = ""
	e.load(ref, e.ref(buildZip(t, wsEng1, other), "WS-ENG-1"))
}

// A rerun can move a zip to another Host: an inventory change makes the zip
// unverified, so its Collection names the zip's own Host. The FROM_COLLECTION
// edge of the old Host stays, and the old Host must not show the collection.
func TestLoad_CoverageFollowsTheCollectionsOwnHost(t *testing.T) {
	e := newLoadEnv(t)
	ref := e.ref(buildZip(t, wsEng1, baseRows(t)), "WS-ENG-1")
	e.load(ref)
	ws := e.node(LabelHost, "WS-ENG-1")
	if cov := e.coverageOf(ws); !cov.Collected || len(cov.Collections) != 1 {
		t.Fatalf("control: coverage = %+v, want one collection", cov)
	}
	// The inventory now holds another host ID for the asset: the zip fails the
	// identity check.
	e.setInventory(strings.Replace(invWS, wsHostID, "0f0f0f0f-0f0f-4f0f-8f0f-0f0f0f0f0f0f", 1), invPLC)
	e.load(ref)
	own := e.node(LabelHost, asset.CollectionHostKey(ref.ZipSHA256))
	if own == nil {
		t.Fatal("control: the rerun wrote no Host for the unverified zip")
	}
	if cov := e.coverageOf(own); !cov.Collected || len(cov.Collections) != 1 || cov.Verified {
		t.Errorf("unverified Host coverage = %+v, want one unverified collection", cov)
	}
	if cov := e.coverageOf(ws); cov.Collected || len(cov.Collections) != 0 || len(cov.FindingIDs) != 0 {
		t.Errorf("old Host coverage = %+v, want not collected: its collection moved to another Host", cov)
	}
}

// A View reads the complete Collection set and the Meta basis once, so one
// walk costs one read of the Collections and not one read for each call.
func TestView_IsOneSnapshot(t *testing.T) {
	e := newLoadEnv(t)
	rows := baseRows(t)
	ref := e.ref(buildZip(t, wsEng1, rows), "WS-ENG-1")
	injected := errors.New("injected")
	e.s.afterData = func() error { return injected }
	if _, err := e.s.Load(e.input(ref)); !errors.Is(err, injected) {
		t.Fatal(err)
	}
	ws := e.node(LabelHost, "WS-ENG-1")
	before := e.view()
	if out, err := before.VisibleOutgoing(ws.ID, EdgeFlowsTo); err != nil || len(out) != 0 {
		t.Fatalf("control: an open collection shows %d edges (err %v)", len(out), err)
	}
	// The collection completes after the view was taken. The old view must
	// not answer: it would show the data of a load that is now gone.
	e.s.afterData = nil
	e.load(ref)
	if _, err := before.VisibleOutgoing(ws.ID, EdgeFlowsTo); !errors.Is(err, ErrStaleView) {
		t.Errorf("the old view walk error = %v, want ErrStaleView", err)
	}
	if _, err := before.CoverageOf(ws.ID); !errors.Is(err, ErrStaleView) {
		t.Errorf("the old view coverage error = %v, want ErrStaleView", err)
	}
	// Positive control: a new view sees the complete collection.
	if out, err := e.view().VisibleOutgoing(ws.ID, EdgeFlowsTo); err != nil || len(out) != 1 {
		t.Errorf("control: the new view shows %d edges (err %v), want 1", len(out), err)
	}
}

// A View taken before a load must not answer after it. After a load that
// drops the inventory firmware row, the old View read the firmware as
// "checked, no CVE" because its stamp kept the old basis.
func TestView_StaleAfterALoad(t *testing.T) {
	e := newLoadEnv(t, invWS, invPLC)
	b1, _, _ := bundleAt(t, commitOne, recPLC)
	in := e.input()
	in.Bundle = b1
	if _, err := e.s.Load(in); err != nil {
		t.Fatal(err)
	}
	firmware := e.node(LabelSoftware, "inventory", "Example Controls", "exampleplc", "2.1.0")
	ws := e.node(LabelHost, "WS-ENG-1")
	v0 := e.view()
	if r, err := v0.CVEResultOf(firmware.ID); err != nil || !r.Checked || !slices.Equal(cveIDs(r), []string{"CVE-2099-0200"}) {
		t.Fatalf("control: v0 firmware = %+v (err %v), want CVE-2099-0200", r, err)
	}
	// The inventory loses the firmware row, and a new bundle comes in.
	e.setInventory(invWS)
	b2, _, _ := bundleAt(t, commitTwo, recEditor)
	in = e.input()
	in.Bundle = b2
	if _, err := e.s.Load(in); err != nil {
		t.Fatal(err)
	}
	if r, err := v0.CVEResultOf(firmware.ID); !errors.Is(err, ErrStaleView) || r.Checked {
		t.Errorf("v0 CVEResultOf = %+v (err %v), want ErrStaleView", r, err)
	}
	if _, err := v0.VisibleOutgoing(ws.ID, EdgeFlowsTo); !errors.Is(err, ErrStaleView) {
		t.Errorf("v0 VisibleOutgoing error = %v, want ErrStaleView", err)
	}
	if _, err := v0.VisibleIncoming(ws.ID, EdgeLoggedOn); !errors.Is(err, ErrStaleView) {
		t.Errorf("v0 VisibleIncoming error = %v, want ErrStaleView", err)
	}
	if _, err := v0.CoverageOf(ws.ID); !errors.Is(err, ErrStaleView) {
		t.Errorf("v0 CoverageOf error = %v, want ErrStaleView", err)
	}
	// Positive control: a fresh View answers, and the firmware is not checked.
	if r, err := e.view().CVEResultOf(firmware.ID); err != nil || r.Checked {
		t.Errorf("control: fresh View firmware = %+v (err %v), want not checked", r, err)
	}
}

// The visible view of an edge carries the parts of the complete collections
// only. The parts of an open collection hold its services, process names,
// accounts and references, and none of them may show.
func TestView_PartsHoldCompleteCollectionsOnly(t *testing.T) {
	e := newLoadEnv(t)
	refA := e.ref(buildZip(t, wsEng1, baseRows(t)), "WS-ENG-1")
	e.load(refA)
	// Zip B reaches the same peer by another service and another process, and
	// has a remote logon by another account. Its load stops before it completes.
	rows := baseRows(t)
	rows[artifactConnections] = `{"Proto":"tcp","LocalIP":"192.0.2.10","LocalPort":49300,"RemoteIP":"198.51.100.20","RemotePort":4840,"State":"ESTABLISHED","Pid":7,"Process":"openproc.exe"}` + "\n"
	rows[artifactLogons] = `{"Account":"mallory","Domain":"CORP","SID":"S-1-5-21-1-2-3-1666","LogonType":10,"SourceIP":"198.51.100.20","Time":"2026-12-12T10:00:00Z","EventID":4624}` + "\n"
	refB := e.ref(buildZip(t, wsEng1, rows), "WS-ENG-1")
	injected := errors.New("injected")
	e.s.afterData = func() error { return injected }
	if _, err := e.s.Load(e.input(refB)); !errors.Is(err, injected) {
		t.Fatalf("Load error = %v", err)
	}
	keyA, keyB := Key(LabelCollection, refA.ZipSHA256), Key(LabelCollection, refB.ZipSHA256)
	mallory := Key(LabelAccount, "CORP", "mallory", "S-1-5-21-1-2-3-1666") // the parts name an account by its key
	// The EvidenceRef of the open collection names its zip and its records by
	// SHA-256, and these are not the collection key. A record SHA-256 that the
	// complete collection also holds is no secret, so it is left out.
	secrets := []string{keyB, "tcp/4840", "openproc.exe", mallory, refB.ZipSHA256}
	rawEdges := []*storage.Edge{e.edges(EdgeFlowsTo)[0], e.edges(EdgeRemoteLogon)[0]}
	for _, raw := range rawEdges {
		var parts map[string]*edgePart
		if err := json.Unmarshal(raw.Properties[partsProp].Data, &parts); err != nil || parts[keyB] == nil || parts[keyA] == nil {
			t.Fatalf("control: raw parts of %s: %v", raw.Type, err)
		}
		inA := map[string]bool{}
		for _, r := range parts[keyA].Refs {
			inA[r.RecordSHA256] = true
		}
		for _, r := range parts[keyB].Refs {
			if !inA[r.RecordSHA256] {
				secrets = append(secrets, r.RecordSHA256)
			}
		}
	}
	if len(secrets) < 6 {
		t.Fatalf("control: the open collection gave no record SHA-256 (secrets %d)", len(secrets))
	}

	v := e.view()
	ws, plc := e.node(LabelHost, "WS-ENG-1"), e.node(LabelHost, "PLC-1")
	flows, err := v.VisibleOutgoing(ws.ID, EdgeFlowsTo)
	if err != nil || len(flows) != 1 {
		t.Fatalf("FLOWS_TO edges = %d (err %v), want 1", len(flows), err)
	}
	logons, err := v.VisibleOutgoing(plc.ID, EdgeRemoteLogon)
	if err != nil || len(logons) != 1 {
		t.Fatalf("REMOTE_LOGON edges = %d (err %v), want 1", len(logons), err)
	}
	for _, view := range []*storage.Edge{flows[0], logons[0]} {
		var parts map[string]*edgePart
		if err := json.Unmarshal(view.Properties[partsProp].Data, &parts); err != nil {
			t.Fatalf("parts of %s: %v", view.Type, err)
		}
		if len(parts) != 1 || parts[keyA] == nil {
			t.Errorf("%s parts = %v, want only the complete collection", view.Type, slices.Collect(func(yield func(string) bool) {
				for k := range parts {
					if !yield(k) {
						return
					}
				}
			}))
		}
		// No byte of any property of the view names the open collection.
		var all strings.Builder
		for name, val := range view.Properties {
			all.WriteString(name)
			all.Write(val.Data)
		}
		for _, secret := range secrets {
			if strings.Contains(all.String(), secret) {
				t.Errorf("the view of %s holds %q of the open collection", view.Type, secret)
			}
		}
	}
	// Positive control: the raw edge holds the open parts, so the check can fail.
	raw := string(e.edges(EdgeFlowsTo)[0].Properties[partsProp].Data) + string(e.edges(EdgeRemoteLogon)[0].Properties[partsProp].Data)
	for _, secret := range secrets {
		if !strings.Contains(raw, secret) {
			t.Errorf("control: the raw parts do not hold %q", secret)
		}
	}
}

// LOGGED_ON goes from an Account to a Host, so a walk from the Host reaches
// its Accounts through incoming edges. The walk follows the same visibility
// rule as the outgoing one.
func TestView_VisibleIncoming(t *testing.T) {
	e := newLoadEnv(t)
	e.load(e.ref(buildZip(t, wsEng1, baseRows(t)), "WS-ENG-1"))
	rows := baseRows(t)
	rows[artifactLogons] = `{"Account":"mallory","Domain":"CORP","SID":"S-1-5-21-1-2-3-1666","LogonType":2,"SourceIP":"","Time":"2026-12-12T10:00:00Z","EventID":4624}` + "\n"
	injected := errors.New("injected")
	e.s.afterData = func() error { return injected }
	if _, err := e.s.Load(e.input(e.ref(buildZip(t, wsEng1, rows), "WS-ENG-1"))); !errors.Is(err, injected) {
		t.Fatalf("Load error = %v", err)
	}
	ws := e.node(LabelHost, "WS-ENG-1")
	v := e.view()
	in, err := v.VisibleIncoming(ws.ID, EdgeLoggedOn, EdgeRemoteLogon)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, ed := range in {
		from, _ := e.endpoints(ed)
		names = append(names, from.Properties["name"].String())
	}
	slices.Sort(names)
	// The LOGGED_ON edge of alice and the REMOTE_LOGON edge of the PLC Host
	// (which has no name). The open collection adds mallory.
	if len(in) != 2 || !slices.Contains(names, "alice") {
		t.Errorf("incoming edges from %q, want alice and the PLC host only", names)
	}
	for _, ed := range in {
		if from, _ := e.endpoints(ed); str(from.Properties, "name") == "mallory" {
			t.Errorf("the walk reached the Account of an open collection")
		}
		if ed.ToNodeID != ws.ID {
			t.Errorf("an incoming edge ends at node %d, want the host %d", ed.ToNodeID, ws.ID)
		}
	}
	// Positive controls: the raw store holds the open edge, and the type
	// filter keeps the other types out.
	raw, err := e.s.gs.GetIncomingEdgesForTenant(ws.ID, e.s.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) <= len(in) {
		t.Errorf("control: the raw store holds %d incoming edges, the view %d", len(raw), len(in))
	}
	if only, err := v.VisibleIncoming(ws.ID, EdgeFlowsTo); err != nil || len(only) != 0 {
		t.Errorf("a type that the host has no incoming edge of gave %d edges (err %v)", len(only), err)
	}
}

// A collection ref with a hostile asset ID is refused before any write. The
// ID would otherwise reach the store as claimed_id and break every report.
func TestLoad_RefusesAHostileAssetID(t *testing.T) {
	cases := map[string]string{
		"invalid UTF-8": "WS-\xffENG-1",
		"NUL":           "WS\x00-1",
		"C0 control":    "WS\n1",
		"DEL":           "WS\x7f1",
		"C1 control":    "WS\u008512",
		"too long":      strings.Repeat("A", asset.MaxIDLen+1),
		"empty":         "",
	}
	for name, id := range cases {
		t.Run(name, func(t *testing.T) {
			e := newLoadEnv(t)
			// The zip is stored, so only the asset ID can make the load fail.
			good := e.ref(buildZip(t, wsEng1, baseRows(t)), "WS-ENG-1").ZipSHA256
			_, err := e.s.Load(e.input(CollectionRef{ZipSHA256: good, AssetID: id}))
			if err == nil {
				t.Fatal("the asset ID was accepted")
			}
			if strings.Contains(err.Error(), id) && id != "" {
				t.Errorf("the error carries the input bytes: %q", err)
			}
			if n, ed := e.totals(); n != 0 || ed != 0 {
				t.Errorf("a refused load wrote %d nodes and %d edges", n, ed)
			}
		})
	}
	// Positive control: a valid ID at the length limit passes the check, and a
	// stored zip with a valid ID loads.
	good := strings.Repeat("a", 64)
	if err := CheckCollectionRef(CollectionRef{ZipSHA256: good, AssetID: strings.Repeat("A", asset.MaxIDLen)}); err != nil {
		t.Errorf("a valid ref was refused: %v", err)
	}
	e := newLoadEnv(t)
	e.load(e.ref(buildZip(t, wsEng1, baseRows(t)), "WS-ENG-1"))
}

// An inventory zone that the register does not hold is refused before any
// write: an IT-tagged asset with a typo in its OT zone must not stay IT. The
// error names the inventory line and the rule, never the cell.
func TestLoad_RefusesAnInventoryZoneTheRegisterLacks(t *testing.T) {
	typo := strings.Replace(invPLC, ",ot-cell,", ",ot-cel,", 1)
	e := newLoadEnv(t, invWS, typo)
	_, err := e.s.Load(e.input(e.ref(buildZip(t, wsEng1, baseRows(t)), "WS-ENG-1")))
	if err == nil || !strings.Contains(err.Error(), "inventory line 3") || !strings.Contains(err.Error(), "names no zone of the register") {
		t.Fatalf("Load: err = %v, want the line and the rule", err)
	}
	if strings.Contains(err.Error(), "ot-cel") {
		t.Errorf("the error holds the cell: %v", err)
	}
	if n, m := e.totals(); n != 0 || m != 0 {
		t.Errorf("the refused load wrote %d nodes and %d edges", n, m)
	}
	// Positive control: the register zone loads.
	e.setInventory(invWS, invPLC)
	e.loadBase(nil)
	if n, _ := e.totals(); n == 0 {
		t.Error("control: the load wrote nothing")
	}
}

// putText stores text in the evidence store under its own SHA-256, as graph
// load does for the register files, and returns the hash.
func (e *loadEnv) putText(text string) string {
	e.t.Helper()
	sum := sha256.Sum256([]byte(text))
	in, err := e.ev.Put(strings.NewReader(text), hex.EncodeToString(sum[:]))
	if err != nil {
		e.t.Fatal(err)
	}
	return in.SHA256
}

// A load records the SHA-256 of its inventory, zone register and conduit
// list, and every query result names them.
func TestLoad_RecordsTheInputHashes(t *testing.T) {
	e := newLoadEnv(t)
	res, err := e.s.ReachOT(DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	// Positive control: before a load no input is named.
	if res.Inputs != (InputHashes{}) {
		t.Fatalf("control: inputs before a load = %+v", res.Inputs)
	}
	in := e.input(e.ref(buildZip(t, wsEng1, baseRows(t)), "WS-ENG-1"))
	in.ZonesSHA256, in.ConduitsSHA256 = e.putText("zone register bytes"), e.putText("conduit list bytes")
	if _, err := e.s.Load(in); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if res, err = e.s.ReachOT(DefaultLimits); err != nil {
		t.Fatal(err)
	}
	want := InputHashes{Inventory: e.invSHA, Zones: in.ZonesSHA256, Conduits: in.ConduitsSHA256}
	if res.Inputs != want {
		t.Errorf("inputs = %+v, want %+v", res.Inputs, want)
	}
	// A hash that names no stored file is refused.
	in.ConduitsSHA256 = strings.Repeat("e", 64)
	if _, err := e.s.Load(in); err == nil || !strings.Contains(err.Error(), "conduit list") {
		t.Errorf("Load with a conduit hash that is not stored: err = %v", err)
	}
}

// A version 2 inventory has no zone and no firmware column. The load summary
// and every query result say which version the last load read.
func TestLoad_NamesTheInventoryVersion(t *testing.T) {
	e := newLoadEnv(t)
	v2 := "asset_id,client_id,fqdn,zone_class,critical,in_scope,host_id\nWS-ENG-1,,ws-eng-1.corp.example,IT,no,yes," + wsHostID + "\n"
	inv, rej, err := asset.Load(strings.NewReader(v2))
	if err != nil || len(rej) != 0 {
		t.Fatalf("asset.Load: %v %v", rej, err)
	}
	e.inv, e.invSHA = inv, e.putText(v2)
	sum := e.loadBase(nil)
	res, err := e.s.ReachOT(DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if sum.InventoryVersion != 2 || res.InventoryVersion != 2 {
		t.Errorf("version: summary %d, result %d, want 2", sum.InventoryVersion, res.InventoryVersion)
	}
	// Positive control: a version 3 inventory reads as 3.
	e.setInventory(invWS, invPLC)
	sum = e.loadBase(nil)
	if res, err = e.s.ReachOT(DefaultLimits); err != nil {
		t.Fatal(err)
	}
	if sum.InventoryVersion != 3 || res.InventoryVersion != 3 {
		t.Errorf("control: summary %d, result %d, want 3", sum.InventoryVersion, res.InventoryVersion)
	}
}

const recOpenSSL = `{"id":"CVE-2099-0400","affected":[{"source":"cna","vendor":"openssl","product":"openssl","versions":[{"version":"1.0.0","status":"affected","lessThan":"3.0.0","versionType":"semver"}]}]}`

// debianRow is a Linux package row: the source gives no publisher.
func debianRow(name, version string) string {
	return fmt.Sprintf(`{"Source":"debian","Publisher":"","Name":%q,"Version":%q}`, name, version) + "\n"
}

// linuxLoad loads WS-ENG-1 with the software rows, a bundle with the
// OpenSSL record and an alias row for openssl.
func linuxLoad(t *testing.T, software string) *loadEnv {
	t.Helper()
	e := newLoadEnv(t)
	b, _, _ := bundleFile(t, recEditor, recOpenSSL)
	aliases, err := cve.LoadAliases(strings.NewReader("source,publisher,name,cve_vendor,cve_product\ndebian,,openssl,openssl,openssl\n"))
	if err != nil {
		t.Fatal(err)
	}
	rows := baseRows(t)
	rows[artifactSoftware] = software
	in := e.input(e.ref(buildZip(t, wsEng1, rows), "WS-ENG-1"))
	in.Bundle, in.Aliases = b, aliases
	if _, err := e.s.Load(in); err != nil {
		t.Fatalf("Load: %v", err)
	}
	return e
}

func (e *loadEnv) cveOfDebian(name, version string) CVEResult {
	e.t.Helper()
	sw := e.node(LabelSoftware, "debian", "", name, version)
	if sw == nil {
		e.t.Fatalf("no Software node %s %s", name, version)
	}
	res, err := e.view().CVEResultOf(sw.ID)
	if err != nil {
		e.t.Fatalf("CVEResultOf: %v", err)
	}
	return res
}

// A Linux package with an alias row matches. One with no alias row and no
// vendor is not checked: it is unchecked in query 5, never "not listed".
func TestLoad_LinuxPackages(t *testing.T) {
	e := linuxLoad(t, debianRow("openssl", "1.1.1")+debianRow("libexample", "1.0")+
		`{"Source":"windows.programs","Publisher":"Example Software","Name":"Example Editor","Version":"2.5.0"}`+"\n")
	if r := e.cveOfDebian("openssl", "1.1.1"); !r.Checked || !slices.Equal(cveIDs(r), []string{"CVE-2099-0400"}) || r.Matches[0].Rule != cve.RuleAlias {
		t.Errorf("openssl = %+v, want checked and matched by alias", r)
	}
	r := e.cveOfDebian("libexample", "1.0")
	if r.Checked || r.NotChecked != "not checked: no vendor" {
		t.Errorf("libexample = %+v, want not checked: no vendor", r)
	}
	res, err := e.s.VulnerableSteppingStones(DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(res.Unchecked, Key(LabelHost, "WS-ENG-1")) {
		t.Errorf("Unchecked = %v, want WS-ENG-1", res.Unchecked)
	}
	// Control: a product with a vendor and no matching CVE is checked.
	if r := e.cveOf("Example Editor", "2.5.0"); !r.Checked || r.NotChecked != "" || len(r.Matches) != 0 {
		t.Errorf("control: Example Editor = %+v, want checked with no match", r)
	}
	// Control: with only the aliased package the host is not unchecked.
	c := linuxLoad(t, debianRow("openssl", "1.1.1"))
	if res, err := c.s.VulnerableSteppingStones(DefaultLimits); err != nil || slices.Contains(res.Unchecked, Key(LabelHost, "WS-ENG-1")) {
		t.Errorf("control: Unchecked = %v, %v", res.Unchecked, err)
	}
}
