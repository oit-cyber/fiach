package main

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/oit-cyber/fiach/internal/cve"
	"github.com/oit-cyber/fiach/internal/evidence"
	"github.com/oit-cyber/fiach/internal/graph"
	"github.com/oit-cyber/fiach/internal/ingest/velociraptor"
	"github.com/oit-cyber/fiach/internal/pathreport"
	"github.com/oit-cyber/fiach/internal/sshsig/sshsigtest"
	"github.com/oit-cyber/fiach/internal/trust"
)

var storeKeyRE = regexp.MustCompile(`^[0-9a-f]{64}\n$`)

func TestKeygenStore_RefusesExisting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.key")
	code, stdout, stderr := runCLI([]string{"keygen", "-store", path})
	if code != exitClean {
		t.Fatalf("exit %d, %s", code, stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want nothing: the key is a secret", stdout)
	}
	key := readFile(t, path)
	if !storeKeyRE.Match(key) {
		t.Fatalf("key file is not 64 lowercase hex characters and a newline: %q", key)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode: %v, %v", fi, err)
	}
	// A second run refuses and leaves the key as it was.
	if code, _, _ := runCLI([]string{"keygen", "-store", path}); code != exitError {
		t.Fatalf("second run: exit %d, want %d", code, exitError)
	}
	if !bytes.Equal(key, readFile(t, path)) {
		t.Fatal("the second run replaced the key")
	}
	// Positive control: a new path works, and the keys differ.
	other := filepath.Join(t.TempDir(), "other.key")
	if code, _, stderr := runCLI([]string{"keygen", "-store", other}); code != exitClean {
		t.Fatalf("control: exit %d, %s", code, stderr)
	}
	if bytes.Equal(key, readFile(t, other)) {
		t.Fatal("two runs gave the same key")
	}
}

func TestKeygenStore_UsageErrors(t *testing.T) {
	k := filepath.Join(t.TempDir(), "k")
	cases := map[string][]string{
		"with out":       {"keygen", "-store", k, "-out", k + "2"},
		"with log":       {"keygen", "-store", k, "-log"},
		"with custodian": {"keygen", "-store", k, "-custodian"},
		"with person":    {"keygen", "-store", k, "-person", "A", "-roles", "operator"},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			code, _, stderr := runCLI(args)
			if code != exitUsage || !strings.Contains(stderr, "-store") {
				t.Fatalf("exit %d, stderr %q", code, stderr)
			}
			if _, err := os.Lstat(k); err == nil {
				t.Fatal("a usage error wrote a key")
			}
		})
	}
}

const (
	gInvHeader = "asset_id,client_id,fqdn,zone_class,critical,in_scope,host_id,ips,zone,vendor,product,firmware\n"
	gHostID    = "9e8d7c6b-5a49-4382-8170-6f5e4d3c2b1a"
	gInventory = gInvHeader +
		"WS-ENG-1,,ws-eng-1.corp.example,IT,no,yes," + gHostID + ",192.0.2.10,it-lan,,,\n" +
		"PLC-1,,plc-1.plant.example,OT,yes,yes,,198.51.100.20,ot-cell,Example Controls,exampleplc,2.1.0\n"
	gZones = "zone_id,zone_class,cidrs,description\n" +
		"it-lan,IT,192.0.2.0/24,Synthetic office network\n" +
		"ot-cell,OT,198.51.100.0/24,Synthetic control cell\n"
	gConduits = "from_zone,to_zone,protocol,port,description\n"
	gConn     = `{"Proto":"tcp","LocalIP":"192.0.2.10","LocalPort":49152,"RemoteIP":"198.51.100.20","RemotePort":502,"State":"ESTABLISHED","Pid":4100,"Process":"engtool.exe"}` + "\n"
	gLogon    = `{"Account":"alice","Domain":"CORP","SID":"S-1-5-21-1-2-3-1001","LogonType":10,"SourceIP":"198.51.100.20","Time":"2026-12-12T08:30:00Z","EventID":4624}` + "\n"
	gCVE      = `{"id":"CVE-2099-0200","affected":[{"source":"cna","vendor":"Example Controls","product":"exampleplc","versions":[{"version":"2.0.0","status":"affected","lessThan":"2.2.0","versionType":"semver"}]}],"solutions":["Install firmware 2.2.0."]}`
	gCVEDate  = "2099-04-05T00:00:00Z"
)

// gZip builds a real-shaped offline collection of WS-ENG-1 with one
// connection row and one logon row.
func gZip(t *testing.T) []byte {
	t.Helper()
	artifacts := []string{"Custom.Fiach.Connections", "Custom.Fiach.Logons", "Custom.Fiach.Software", "Custom.Fiach.YaraHits"}
	rows := map[string]string{artifacts[0]: gConn, artifacts[1]: gLogon, artifacts[2]: "", artifacts[3]: ""}
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	add := func(name, body string) {
		fw, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	total := 0
	for _, a := range artifacts {
		total += strings.Count(rows[a]+velociraptor.EndRow, "\n")
	}
	names := `["` + strings.Join(artifacts, `","`) + `"]`
	add("client_info.json", `{"Hostname":"ws-eng-1","Fqdn":"ws-eng-1.corp.example","HostID":"`+gHostID+`","OS":"windows","IsAdmin":true}`)
	add("collection_context.json", fmt.Sprintf(`{"session_id":"F.GRAPH01","request":{"artifacts":%s},"create_time":1797074254897412226,"total_collected_rows":%d,"state":2,"query_stats":[{"duration":9,"names_with_response":%s,"log_rows":2,"result_rows":%d}]}`, names, total, names, total))
	add("log.json", `{"_ts":1797074254,"level":"DEFAULT","message":"Starting collection\n"}`+"\n")
	for _, a := range artifacts {
		add("results/"+a+".json", rows[a]+velociraptor.EndRow)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// graphEnv holds a signed chain, a store key, the site files and a stored zip.
type graphEnv struct {
	ob                                                    obEnv
	people, customer, storeKey, store, inventory, zones   string
	conduits, evidence, collections, cveFile, cveSig, out string
	zipSHA                                                string
}

func newGraphEnv(t *testing.T) graphEnv {
	t.Helper()
	ob := newObEnv(t)
	ob.record(t, ob.custodian(t))
	ob.peopleInit(t)
	ob.add(t, ob.person(t, "op.key", "Olive Operator", "operator"))
	e := graphEnv{
		ob: ob, people: ob.path("people.csv"), customer: ob.path("customer.json"),
		storeKey: ob.path("store.key"), store: ob.path("graph"), inventory: ob.path("inventory.csv"),
		zones: ob.path("zones.csv"), conduits: ob.path("conduits.csv"), evidence: ob.path("evidence"),
		collections: ob.path("collections.csv"), cveFile: ob.path("cve.jsonl.gz"), cveSig: ob.path("cve.jsonl.gz.sig"),
		out: ob.path("paths"),
	}
	obRun(t, "people", "sign", "-people", e.people, "-customer", e.customer, "-key", ob.path("custodian.key"))
	obRun(t, "keygen", "-store", e.storeKey)
	for path, body := range map[string]string{e.inventory: gInventory, e.zones: gZones, e.conduits: gConduits} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ev, err := evidence.Open(e.evidence, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	in, err := ev.Put(bytes.NewReader(gZip(t)), collectorHex)
	if err != nil {
		t.Fatal(err)
	}
	e.zipSHA = in.SHA256
	rows := "zip_sha256,asset_id\n" + in.SHA256 + ",WS-ENG-1\n"
	if err := os.WriteFile(e.collections, []byte(rows), 0o600); err != nil {
		t.Fatal(err)
	}
	return e
}

// writeBundle makes a gzip CVE bundle of one record, signed with the release
// key of the test chain.
func (e graphEnv) writeBundle(t *testing.T) {
	t.Helper()
	plain := gCVE + "\n" + fmt.Sprintf(`{"end":"fiach.cve.v1","records":1,"commit":%q,"date":%q,"unparsed":0}`, strings.Repeat("a", 40), gCVEDate) + "\n"
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.cveFile, gz.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	sig := sshsigtest.Sign(t, e.ob.releasePrv, cve.Namespace, gz.Bytes())
	if err := os.WriteFile(e.cveSig, sig, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (e graphEnv) loadArgs() []string {
	return []string{"graph", "load", "-people", e.people, "-customer", e.customer, "-storekey", e.storeKey, "-store", e.store,
		"-inventory", e.inventory, "-zones", e.zones, "-conduits", e.conduits, "-evidence", e.evidence, "-collections", e.collections}
}

func (e graphEnv) withCVE() []string {
	return append(e.loadArgs(), "-cve", e.cveFile, "-cve-sig", e.cveSig)
}

func (e graphEnv) pathsArgs(query string) []string {
	return []string{"graph", "paths", "-people", e.people, "-customer", e.customer, "-storekey", e.storeKey, "-store", e.store,
		"-query", query, "-out", e.out}
}

func TestGraphLoad_RequiresChain(t *testing.T) {
	e := newGraphEnv(t)
	noCustomer := make([]string, 0, len(e.loadArgs()))
	for i := 0; i < len(e.loadArgs()); i++ {
		if e.loadArgs()[i] == "-customer" {
			i++
			continue
		}
		noCustomer = append(noCustomer, e.loadArgs()[i])
	}
	if code, _, _ := runCLI(noCustomer); code != exitUsage {
		t.Fatalf("no -customer: exit %d, want %d", code, exitUsage)
	}

	// A record for another customer, with the people list of this customer:
	// the chain refuses it, and the store is never opened or written.
	other := e.ob.path("customer-b.json")
	obRun(t, "customer", "make", "-id", "other-water", "-name", "Other Water", "-custodian-key", e.custodianHex(t), "-out", other)
	if err := os.WriteFile(other+".sig", sshsigtest.Sign(t, e.ob.releasePrv, trust.RecordNamespace, readFile(t, other)), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCLI(withFlag(t, e.loadArgs(), "-customer", other))
	if code != exitError {
		t.Fatalf("other customer: exit %d, stderr %s", code, stderr)
	}
	for _, p := range []string{e.store, e.store + ".lock"} {
		if _, err := os.Lstat(p); err == nil {
			t.Fatalf("the refused run created %s", p)
		}
	}
	e.requireNoInventoryBlob(t, "a refused chain")
	// Positive control: the same files with the right record load, so the
	// refusal came from the record.
	if code, _, stderr := runCLI(e.loadArgs()); code != exitClean {
		t.Fatalf("control: exit %d, stderr %s", code, stderr)
	}
	if _, err := os.Lstat(e.store); err != nil {
		t.Fatalf("control: the load made no store: %v", err)
	}
	if !e.hasInventoryBlob(t) {
		t.Fatal("control: the load stored no inventory, so the check above cannot fail")
	}
}

func (e graphEnv) hasInventoryBlob(t *testing.T) bool {
	t.Helper()
	ev, err := evidence.Open(e.evidence, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(gInventory))
	_, err = ev.Collector(hex.EncodeToString(sum[:]))
	return err == nil
}

func (e graphEnv) requireNoInventoryBlob(t *testing.T, after string) {
	t.Helper()
	if e.hasInventoryBlob(t) {
		t.Errorf("the evidence store holds the inventory after %s: an input was read before the gate", after)
	}
}

// A store that is already locked stops the run before any evidence write.
func TestGraphLoad_LockedStoreWritesNoEvidence(t *testing.T) {
	e := newGraphEnv(t)
	if err := os.WriteFile(e.store+".lock", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runCLI(e.loadArgs()); code != exitError || !strings.Contains(stderr, "locked") {
		t.Fatalf("locked store: exit %d, stderr %q", code, stderr)
	}
	e.requireNoInventoryBlob(t, "a locked store")
	// Positive control: with the lock removed the same run loads and stores
	// the inventory.
	if err := os.Remove(e.store + ".lock"); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runCLI(e.loadArgs()); code != exitClean {
		t.Fatalf("control: exit %d, %s", code, stderr)
	}
	if !e.hasInventoryBlob(t) {
		t.Fatal("control: the load stored no inventory")
	}
}

// graph load exits 3 when a host is not verified or has a gap. Its asset ID
// comes from the responder and the inventory does not confirm it.
func TestGraphLoad_ExitsAttentionForAnUnverifiedHost(t *testing.T) {
	// Positive control: the confirmed asset ID of the fixture exits clean.
	if code, _, stderr := runCLI(newGraphEnv(t).loadArgs()); code != exitClean {
		t.Fatalf("control: exit %d, %s", code, stderr)
	}
	e := newGraphEnv(t)
	rows := "zip_sha256,asset_id\n" + e.zipSHA + ",WS-NOT-IN-INVENTORY\n"
	if err := os.WriteFile(e.collections, []byte(rows), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runCLI(e.loadArgs())
	if code != exitAttention || !strings.Contains(stdout, "Attention: asset") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// custodianHex returns the public key of the custodian key file of the chain.
func (e graphEnv) custodianHex(t *testing.T) string {
	t.Helper()
	return strings.Split(strings.TrimSpace(obRun(t, "keygen", "-custodian", "-out", e.ob.path("custodian2.key"))), ",")[1]
}

func TestGraphLoad_TenantIsCustomerID(t *testing.T) {
	e := newGraphEnv(t)
	if code, _, stderr := runCLI(e.loadArgs()); code != exitClean {
		t.Fatalf("load: exit %d, %s", code, stderr)
	}
	keyHex := strings.TrimSpace(string(readFile(t, e.storeKey)))
	raw, err := hex.DecodeString(keyHex)
	if err != nil || len(raw) != 32 {
		t.Fatal("bad store key")
	}
	var key [32]byte
	copy(key[:], raw)
	hostsOf := func(tenant string) int {
		s, err := graph.Open(e.store, key, tenant)
		if err != nil {
			t.Fatalf("open as %s: %v", tenant, err)
		}
		defer func() {
			if err := s.Close(); err != nil {
				t.Errorf("close: %v", err)
			}
		}()
		res, err := s.ReachOT(graph.DefaultLimits)
		if err != nil {
			t.Fatal(err)
		}
		return len(res.Coverage)
	}
	if n := hostsOf("acme-water"); n == 0 {
		t.Error("the customer_id tenant holds no hosts")
	}
	// Positive control: a fresh store of another tenant sees nothing, so the
	// count above came from the tenant. A second tenant on this store is
	// refused (TestGraphLoad_RefusesAnotherCustomersStore).
	e.store = filepath.Join(filepath.Dir(e.store), "other-graph")
	if n := hostsOf("other-water"); n != 0 {
		t.Errorf("another tenant sees %d hosts", n)
	}
}

// folderDigest hashes the names, modes and bytes of every file under dir.
func folderDigest(t *testing.T, dir string) string {
	t.Helper()
	h := sha256.New()
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintf(h, "%s %v %d\n", p, info.Mode(), info.Size()); err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		b, err := os.ReadFile(p) //nolint:gosec // G304: a path under the test folder.
		h.Write(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// otherCustomer makes a second environment: a valid chain for "other-water".
func otherCustomer(t *testing.T) graphEnv {
	t.Helper()
	e := newGraphEnv(t)
	for _, p := range []string{e.ob.path("custodian.key"), e.people + ".sig", e.customer + ".sig"} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	pub := e.ob.custodian(t)
	if err := os.Remove(e.customer); err != nil {
		t.Fatal(err)
	}
	obRun(t, "customer", "make", "-id", "other-water", "-name", "Other Water", "-custodian-key", pub, "-out", e.customer)
	e.ob.signRecord(t, e.ob.releasePrv)
	obRun(t, "people", "sign", "-people", e.people, "-customer", e.customer, "-key", e.ob.path("custodian.key"))
	return e
}

func TestGraphLoad_RefusesAnotherCustomersStore(t *testing.T) {
	a := newGraphEnv(t)
	if code, _, stderr := runCLI(a.loadArgs()); code != exitClean {
		t.Fatalf("load as acme-water: exit %d, %s", code, stderr)
	}
	b := otherCustomer(t)
	// Positive control: the chain of the other customer is valid. It loads
	// into a store folder of its own.
	if code, _, stderr := runCLI(b.loadArgs()); code != exitClean {
		t.Fatalf("control: other-water into its own store: exit %d, %s", code, stderr)
	}
	// The store folder and the key of customer A, with the chain of customer B.
	b.store, b.storeKey = a.store, a.storeKey
	before := folderDigest(t, a.store)
	for name, args := range map[string][]string{"load": b.loadArgs(), "paths": b.pathsArgs("reach-ot")} {
		code, _, stderr := runCLI(args)
		if code != exitError || !strings.Contains(stderr, "use the store folder and key of this customer") {
			t.Fatalf("%s: exit %d, stderr %q", name, code, stderr)
		}
		if strings.Contains(stderr, "other-water") || strings.Contains(stderr, "acme-water") {
			t.Errorf("%s: the message names a customer: %q", name, stderr)
		}
	}
	if after := folderDigest(t, a.store); after != before {
		t.Error("a refused run changed the store folder")
	}
	// Positive control: customer A still opens the folder.
	if code, _, stderr := runCLI(a.pathsArgs("reach-ot")); code != exitClean {
		t.Fatalf("control: customer A paths: exit %d, %s", code, stderr)
	}
}

func TestGraphLoad_PutsTheInventoryInTheEvidenceStore(t *testing.T) {
	e := newGraphEnv(t)
	if code, _, stderr := runCLI(e.loadArgs()); code != exitClean {
		t.Fatalf("load: exit %d, %s", code, stderr)
	}
	ev, err := evidence.Open(e.evidence, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(gInventory))
	invSHA := hex.EncodeToString(sum[:])
	if _, err := ev.Collector(invSHA); err != nil {
		t.Errorf("the inventory is not in the evidence store: %v", err)
	}
	// Positive control: a hash that was never stored is not found.
	if _, err := ev.Collector(strings.Repeat("0", 64)); err == nil {
		t.Error("control: an unknown hash was found")
	}
}

func TestGraphLoad_NoCVEPassSaysSo(t *testing.T) {
	e := newGraphEnv(t)
	code, stdout, stderr := runCLI(e.loadArgs())
	if code != exitClean || !strings.Contains(stdout, "CVE: not loaded") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	e2 := newGraphEnv(t)
	e2.writeBundle(t)
	code, stdout, stderr = runCLI(e2.withCVE())
	if code != exitClean || !strings.Contains(stdout, "CVE: 1 ") {
		t.Fatalf("with CVE: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestGraphLoad_UsageErrors(t *testing.T) {
	e := newGraphEnv(t)
	cases := map[string][]string{
		"cve without sig":     append(e.loadArgs(), "-cve", e.cveFile),
		"sig without cve":     append(e.loadArgs(), "-cve-sig", e.cveSig),
		"aliases without cve": append(e.loadArgs(), "-aliases", e.inventory),
		"no store":            withFlag(t, e.loadArgs(), "-store", ""),
		"extra argument":      append(e.loadArgs(), "x"),
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			if code, _, stderr := runCLI(args); code != exitUsage {
				t.Fatalf("exit %d, stderr %s", code, stderr)
			}
			if _, err := os.Lstat(e.store); err == nil {
				t.Fatal("a usage error made the store")
			}
		})
	}
	if code, _, _ := runCLI([]string{"graph"}); code != exitUsage {
		t.Errorf("graph with no subcommand: exit %d", code)
	}
	if code, _, _ := runCLI([]string{"graph", "nope"}); code != exitUsage {
		t.Errorf("graph with a bad subcommand: exit %d", code)
	}
}

func TestGraphPaths_WritesJSONAndMarkdown(t *testing.T) {
	e := newGraphEnv(t)
	e.writeBundle(t)
	if code, _, stderr := runCLI(e.withCVE()); code != exitClean {
		t.Fatalf("load: exit %d, %s", code, stderr)
	}
	code, stdout, stderr := runCLI(e.pathsArgs("vuln"))
	if code != exitClean {
		t.Fatalf("paths: exit %d, stdout %s, stderr %s", code, stdout, stderr)
	}
	md := string(readFile(t, e.out+".md"))
	first := ""
	for _, l := range strings.Split(md, "\n") {
		if strings.HasPrefix(l, "## ") {
			first = l
			break
		}
	}
	if first != "## Coverage" {
		t.Errorf("first section is %q, want Coverage", first)
	}
	var rep pathreport.Report
	if err := json.Unmarshal(readFile(t, e.out+".json"), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Format != "fiach.paths.v1" || rep.CVEDataAsOf != gCVEDate {
		t.Errorf("format %q, cve_data_as_of %q", rep.Format, rep.CVEDataAsOf)
	}
	n := 0
	for _, l := range strings.Split(md, "\n") {
		if strings.Contains(l, "CVE-2099-0200") {
			n++
			if !strings.HasSuffix(l, "CVE data as of "+gCVEDate) {
				t.Errorf("vulnerability line %q does not end with the CVE date", l)
			}
		}
	}
	if n != 1 || len(rep.Vulns) != 1 {
		t.Errorf("%d Markdown lines and %d JSON entries for the CVE, want 1 and 1", n, len(rep.Vulns))
	}
	// The report never replaces a file.
	before := readFile(t, e.out+".json")
	if code, _, _ := runCLI(e.pathsArgs("vuln")); code != exitError {
		t.Errorf("second run: exit %d, want %d", code, exitError)
	}
	if !bytes.Equal(before, readFile(t, e.out+".json")) {
		t.Error("the second run replaced the report")
	}
}

func TestGraphPaths_NoCVEPassSaysSoftwareWasNotChecked(t *testing.T) {
	e := newGraphEnv(t)
	if code, _, stderr := runCLI(e.loadArgs()); code != exitClean {
		t.Fatalf("load: exit %d, %s", code, stderr)
	}
	if code, _, stderr := runCLI(e.pathsArgs("vuln")); code != exitClean {
		t.Fatalf("paths: exit %d, %s", code, stderr)
	}
	if md := string(readFile(t, e.out+".md")); !strings.Contains(md, "The CVE data was not loaded: the software was not checked.") {
		t.Errorf("the report does not say that the CVE data was not loaded:\n%s", md)
	}
}

func TestGraphPaths_EveryQueryRuns(t *testing.T) {
	e := newGraphEnv(t)
	if code, _, stderr := runCLI(e.loadArgs()); code != exitClean {
		t.Fatalf("load: exit %d, %s", code, stderr)
	}
	for i, q := range []string{"reach-ot", "blast", "credential", "conduit", "vuln"} {
		args := withFlag(t, e.pathsArgs(q), "-out", filepath.Join(e.ob.dir, fmt.Sprintf("q%d", i)))
		if code, _, stderr := runCLI(args); code != exitClean {
			t.Errorf("%s: exit %d, %s", q, code, stderr)
		}
	}
	// reach-ot finds the connection of the fixture: the path WS-ENG-1 to PLC-1.
	reach := string(readFile(t, filepath.Join(e.ob.dir, "q0.md")))
	if !strings.Contains(reach, "Path 1:") {
		t.Errorf("reach-ot found no path:\n%s", reach)
	}
	// Positive control: an unknown query is a usage error.
	if code, _, _ := runCLI(withFlag(t, e.pathsArgs("nope"), "-out", filepath.Join(e.ob.dir, "bad"))); code != exitUsage {
		t.Errorf("unknown query: exit %d, want %d", code, exitUsage)
	}
	for _, args := range [][]string{append(e.pathsArgs("reach-ot"), "-hops", "0"), append(e.pathsArgs("reach-ot"), "-hops", "11"), append(e.pathsArgs("reach-ot"), "-max", "0")} {
		if code, _, _ := runCLI(withFlag(t, args, "-out", filepath.Join(e.ob.dir, "bad2"))); code != exitUsage {
			t.Errorf("%v: exit %d, want %d", args[len(args)-2:], code, exitUsage)
		}
	}
}

// A failed second write must not leave FILE.json behind: a rerun would be
// refused because the name exists.
func TestGraphPaths_RemovesTheJSONWhenTheMarkdownFails(t *testing.T) {
	e := newGraphEnv(t)
	if code, _, stderr := runCLI(e.loadArgs()); code != exitClean {
		t.Fatalf("load: exit %d, %s", code, stderr)
	}
	old := writeReport
	t.Cleanup(func() { writeReport = old })
	writeReport = func(path string, body []byte) error {
		if strings.HasSuffix(path, ".md") {
			return fmt.Errorf("create file: disk full")
		}
		return old(path, body)
	}
	if code, _, stderr := runCLI(e.pathsArgs("reach-ot")); code != exitError || !strings.Contains(stderr, "disk full") {
		t.Fatalf("failing write: exit %d, stderr %q", code, stderr)
	}
	if _, err := os.Lstat(e.out + ".json"); err == nil {
		t.Error("the JSON file stayed after the Markdown write failed")
	}
	// Positive control: with the writer restored, a rerun with the same -out
	// is not refused, and both files exist.
	writeReport = old
	if code, _, stderr := runCLI(e.pathsArgs("reach-ot")); code != exitClean {
		t.Fatalf("rerun: exit %d, stderr %q", code, stderr)
	}
	for _, p := range []string{e.out + ".json", e.out + ".md"} {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("rerun: %v", err)
		}
	}
}

func TestLoadStoreKey_Refusals(t *testing.T) {
	good := strings.Repeat("ab", 32)
	cases := []struct {
		name, body string
		mode       os.FileMode
	}{
		{"group readable", good + "\n", 0o640},
		{"group writable", good + "\n", 0o620},
		{"other readable", good + "\n", 0o604},
		{"uppercase hex", strings.ToUpper(good) + "\n", 0o600},
		{"no newline", good, 0o600},
		{"CRLF", good + "\r\n", 0o600},
		{"too short", good[:62] + "\n", 0o600},
		{"too long", good + "ab\n", 0o600},
		{"not hex", strings.Repeat("zz", 32) + "\n", 0o600},
		{"empty", "", 0o600},
		{"all zero", strings.Repeat("00", 32) + "\n", 0o600},
		{"extra line", good + "\n" + good + "\n", 0o600},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "store.key")
			if err := os.WriteFile(path, []byte(tc.body), tc.mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, tc.mode); err != nil { // the umask can clear a bit
				t.Fatal(err)
			}
			if _, err := loadStoreKey(path); err == nil {
				t.Fatal("the key file was accepted")
			}
		})
	}
	// Positive control: the valid key in a 0600 file loads, and the bytes match.
	path := filepath.Join(t.TempDir(), "store.key")
	if err := os.WriteFile(path, []byte(good+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := loadStoreKey(path)
	if err != nil || key[0] != 0xab || key[31] != 0xab {
		t.Fatalf("valid key: %x, %v", key, err)
	}
}

// graph load refuses an inventory zone that the register lacks with exit 1,
// before it puts the inventory in the evidence store. The error names the
// line and the rule, never the cell.
func TestGraphLoad_RefusesAnUnknownInventoryZone(t *testing.T) {
	e := newGraphEnv(t)
	typo := strings.Replace(gInventory, ",ot-cell,", ",ot-cel,", 1)
	if err := os.WriteFile(e.inventory, []byte(typo), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCLI(e.loadArgs())
	if code != exitError || !strings.Contains(stderr, "inventory line 3") || strings.Contains(stderr, "ot-cel") {
		t.Fatalf("exit %d, stderr %q: want exit 1 with the line and no cell", code, stderr)
	}
	ev, err := evidence.Open(e.evidence, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(typo))
	if _, err := ev.Collector(hex.EncodeToString(sum[:])); err == nil {
		t.Error("the refused load put the inventory in the evidence store")
	}
	// Positive control: the register zone loads.
	if err := os.WriteFile(e.inventory, []byte(gInventory), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runCLI(e.loadArgs()); code != exitClean {
		t.Fatalf("control: exit %d, %s", code, stderr)
	}
}

// graph load puts the zone register and the conduit list in the evidence
// store, and a path report names the three inputs of the load.
func TestGraphLoad_RecordsTheRegisterFiles(t *testing.T) {
	e := newGraphEnv(t)
	if code, _, stderr := runCLI(e.loadArgs()); code != exitClean {
		t.Fatalf("load: exit %d, %s", code, stderr)
	}
	ev, err := evidence.Open(e.evidence, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	var hashes []string
	for _, body := range []string{gInventory, gZones, gConduits} {
		sum := sha256.Sum256([]byte(body))
		h := hex.EncodeToString(sum[:])
		hashes = append(hashes, h)
		got, err := ev.Collector(h)
		if err != nil || got != h {
			t.Errorf("evidence record of an input = %q, %v; want its own SHA-256", got, err)
		}
	}
	if code, _, stderr := runCLI(e.pathsArgs("reach-ot")); code != exitClean {
		t.Fatalf("paths: exit %d, %s", code, stderr)
	}
	md := string(readFile(t, e.out+".md"))
	want := fmt.Sprintf("- Inputs of the last load: inventory SHA-256 %s, zone register SHA-256 %s, conduit list SHA-256 %s.", hashes[0], hashes[1], hashes[2])
	if !strings.Contains(md, want) {
		t.Errorf("the report lacks %q:\n%s", want, md)
	}
}

// A version 2 inventory loads, and graph load and the path report say that
// it has no zones and no OT firmware.
func TestGraphLoad_SaysTheInventoryIsVersion2(t *testing.T) {
	e := newGraphEnv(t)
	v2 := "asset_id,client_id,fqdn,zone_class,critical,in_scope,host_id\nWS-ENG-1,,ws-eng-1.corp.example,IT,no,yes," + gHostID + "\n"
	if err := os.WriteFile(e.inventory, []byte(v2), 0o600); err != nil {
		t.Fatal(err)
	}
	const note = "inventory version 2: no zones and no OT firmware"
	code, stdout, stderr := runCLI(e.loadArgs())
	if code != exitClean || !strings.Contains(stdout, note) {
		t.Fatalf("exit %d, stdout %q, stderr %q: want the note", code, stdout, stderr)
	}
	if code, _, stderr := runCLI(e.pathsArgs("reach-ot")); code != exitClean {
		t.Fatalf("paths: exit %d, %s", code, stderr)
	}
	if md := string(readFile(t, e.out+".md")); !strings.Contains(md, note) {
		t.Errorf("the report lacks the note:\n%s", md)
	}
	// Positive control: a version 3 inventory gives no note.
	e3 := newGraphEnv(t)
	if code, stdout, _ := runCLI(e3.loadArgs()); code != exitClean || strings.Contains(stdout, note) {
		t.Errorf("control: exit %d, stdout %q", code, stdout)
	}
}

// A refused input must leave no store behind: on a new -store folder, the
// folder, its tenant marker and its lock must not exist after the refusal.
func TestGraphLoad_RefusedInputCreatesNoStore(t *testing.T) {
	e := newGraphEnv(t)
	typo := strings.Replace(gInventory, ",ot-cell,", ",ot-cel,", 1)
	if err := os.WriteFile(e.inventory, []byte(typo), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runCLI(e.loadArgs()); code != exitError {
		t.Fatalf("exit %d, stderr %q: want exit %d", code, stderr, exitError)
	}
	for _, p := range []string{e.store, e.store + ".lock"} {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("the refused load created %s", filepath.Base(p))
		}
	}
	// Positive control: the same files with the right zone make the store, so
	// the check above can fail.
	if err := os.WriteFile(e.inventory, []byte(gInventory), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runCLI(e.loadArgs()); code != exitClean {
		t.Fatalf("control: exit %d, %s", code, stderr)
	}
	if _, err := os.Lstat(e.store); err != nil {
		t.Errorf("control: the load made no store: %v", err)
	}
}
