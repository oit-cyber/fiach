package main

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/oit-cyber/fiach/internal/actionlog"
	"github.com/oit-cyber/fiach/internal/approval"
	"github.com/oit-cyber/fiach/internal/assess"
	"github.com/oit-cyber/fiach/internal/asset"
	"github.com/oit-cyber/fiach/internal/detect"
	"github.com/oit-cyber/fiach/internal/ingest/velociraptor"
	"github.com/oit-cyber/fiach/internal/plan"
	"github.com/oit-cyber/fiach/internal/policy"
	"github.com/oit-cyber/fiach/internal/release"
	"github.com/oit-cyber/fiach/internal/report"
	"github.com/oit-cyber/fiach/internal/trust"
)

func TestKeygen_WritesSeedAndRow(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "op.key")
	logPath := filepath.Join(dir, "log.key")
	args := []string{"keygen", "-out", keyPath, "-person", "Alex Operator", "-roles", "operator+approver"}
	code, row, stderr := runCLI(args)
	if code != exitClean {
		t.Fatalf("exit %d, %s", code, stderr)
	}
	fi, err := os.Stat(keyPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v, %v", fi, err)
	}
	if _, err := actionlog.LoadKey(keyPath); err != nil {
		t.Fatalf("LoadKey: %v", err)
	}
	code, logLine, stderr := runCLI([]string{"keygen", "-out", logPath, "-log"})
	if code != exitClean || !strings.HasPrefix(logLine, "log_key,") {
		t.Fatalf("-log: exit %d, %q, %s", code, logLine, stderr)
	}
	list := "format,fiach.people.v1\n" + logLine + "key_id,person,roles,public_key_hex\n" + row
	p, err := approval.LoadPeople(strings.NewReader(list))
	if err != nil {
		t.Fatalf("LoadPeople: %v\n%s", err, list)
	}
	logKey, err := actionlog.LoadKey(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(p.LogKey(), logKey[ed25519.SeedSize:]) {
		t.Fatal("log key differs")
	}
	before := readFile(t, keyPath)
	if code, _, _ := runCLI(args); code != exitError {
		t.Fatalf("second run: exit %d, want %d", code, exitError)
	}
	if !bytes.Equal(before, readFile(t, keyPath)) {
		t.Fatal("the second run replaced the key")
	}
}

func TestKeygen_UsageErrors(t *testing.T) {
	k := filepath.Join(t.TempDir(), "k")
	cases := map[string][]string{
		"no out":          {"keygen", "-person", "A", "-roles", "operator"},
		"no person":       {"keygen", "-out", k, "-roles", "operator"},
		"no roles":        {"keygen", "-out", k, "-person", "A"},
		"bad roles":       {"keygen", "-out", k, "-person", "A", "-roles", "root"},
		"log with person": {"keygen", "-out", k, "-log", "-person", "A"},
		"log with roles":  {"keygen", "-out", k, "-log", "-roles", "operator"},
		"extra argument":  {"keygen", "-out", k, "-log", "x"},
		"unknown flag":    {"keygen", "-out", k, "-log", "-force"},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			if code, _, _ := runCLI(args); code != exitUsage {
				t.Fatalf("exit %d, want %d", code, exitUsage)
			}
			if _, err := os.Lstat(k); err == nil {
				t.Fatal("a usage error wrote a key")
			}
		})
	}
}

// planEnv holds a store with the fixture assessed, keys and a people list.
type planEnv struct {
	dir, store, zipSHA, people, opKey, logKey, actionLog, out string
	// customer is the signed customer record. ob made it and the people
	// list through the onboarding commands, and it holds the test release key.
	customer     string
	custodianHex string
	ob           obEnv
	// inv is a copy of the fixture inventory with the custodian signature
	// beside it. plan, approve and respond refuse an unsigned inventory.
	inv string
}

// planPerson is one extra person that the people list holds.
type planPerson struct{ file, name, roles string }

func newPlanEnv(t *testing.T) planEnv { return newPlanEnvFor(t, fixtureZip, exitAttention) }

// newPlanEnvFor assesses zipPath, which must give assessExit.
func newPlanEnvFor(t *testing.T, zipPath string, assessExit int) planEnv {
	t.Helper()
	return newPlanEnvPeople(t, zipPath, assessExit, nil)
}

// newPlanEnvPeople onboards through the commands: a signed customer record,
// a people list with the operator and the extra people, and the custodian
// signature on that list. The list is final after this call, because a signed
// list refuses any later row.
func newPlanEnvPeople(t *testing.T, zipPath string, assessExit int, extra []planPerson) planEnv {
	t.Helper()
	ob := newObEnv(t)
	dir := ob.dir
	e := planEnv{
		dir: dir, store: filepath.Join(dir, "store"), people: filepath.Join(dir, "people.csv"),
		opKey: filepath.Join(dir, "op.key"), logKey: filepath.Join(dir, "log.key"),
		actionLog: filepath.Join(dir, "action.log"), out: filepath.Join(dir, "plan.json"),
		customer: ob.path("customer.json"), ob: ob,
	}
	rep := filepath.Join(dir, "report")
	args := []string{"assess", "-zip", zipPath, "-asset-id", "WS-OFF-17", "-inventory", fixtureInv,
		"-collector-sha256", collectorHex, "-evidence", e.store, "-out", rep}
	if code, _, stderr := runCLI(args); code != assessExit {
		t.Fatalf("assess: exit %d, %s", code, stderr)
	}
	var r report.Report
	if err := json.Unmarshal(readFile(t, filepath.Join(rep, "report.json")), &r); err != nil {
		t.Fatal(err)
	}
	e.zipSHA = r.Collection.ZipSHA256

	e.custodianHex = ob.custodian(t)
	ob.record(t, e.custodianHex)
	ob.peopleInit(t)
	ob.add(t, ob.person(t, "op.key", "Alex Operator", "operator"))
	for _, p := range extra {
		ob.add(t, ob.person(t, p.file, p.name, p.roles))
	}
	obRun(t, "people", "sign", "-people", e.people, "-customer", e.customer, "-key", ob.path("custodian.key"))
	e.inv = inventoryCopy(t, ob)
	signInventory(t, ob, e.inv)
	// Every log starts with an init entry, so plan and respond have a log to use.
	obRun(t, e.initArgs()...)
	return e
}

func mustRun(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	code, stdout, stderr := runCLI(args)
	if code != exitClean {
		t.Fatalf("%v: exit %d, %s", args, code, stderr)
	}
	return code, stdout, stderr
}

func (e planEnv) args() []string {
	return []string{"plan", "-evidence", e.store, "-zip-sha256", e.zipSHA, "-asset-id", "WS-OFF-17",
		"-inventory", e.inv, "-people", e.people, "-customer", e.customer, "-key", e.opKey,
		"-actionlog", e.actionLog, "-logkey", e.logKey, "-head", headArg(e.actionLog, e.logKey), "-out", e.out}
}

// headArg returns the head of the log as N:HASH, as the change ticket holds
// it. When the log cannot be read, it returns a well-formed head that no log
// holds, so that a test of a missing or bad log still reaches that check.
func headArg(logPath, logKeyPath string) string {
	none := "1:" + strings.Repeat("0", 64)
	key, err := actionlog.LoadKey(logKeyPath)
	if err != nil {
		return none
	}
	f, err := os.Open(logPath) //nolint:gosec // G304: a path the test builds.
	if err != nil {
		return none
	}
	defer f.Close() //nolint:errcheck // read-only file
	h, err := actionlog.Verify(f, ed25519.PublicKey(key[ed25519.SeedSize:]), actionlog.VerifyOptions{})
	if err != nil || h.Seq == 0 {
		return none
	}
	return fmt.Sprintf("%d:%s", h.Seq, h.Hash)
}

func TestPlan_EndToEnd(t *testing.T) {
	e := newPlanEnv(t)
	code, stdout, stderr := runCLI(e.args())
	if code != exitAttention {
		t.Fatalf("exit %d, stdout %s, stderr %s", code, stdout, stderr)
	}
	people, err := approval.LoadPeople(bytes.NewReader(readFile(t, e.people)))
	if err != nil {
		t.Fatal(err)
	}
	s, err := plan.Read(readFile(t, e.out), people)
	if err != nil {
		t.Fatalf("plan.Read: %v", err)
	}
	if len(s.Body.Items) != 2 {
		t.Fatalf("%d items, want 2", len(s.Body.Items))
	}
	if s.Body.ZipSHA256 != e.zipSHA || s.Body.CollectorSHA256 != collectorHex {
		t.Fatalf("hashes: %+v", s.Body)
	}
	for _, it := range s.Body.Items {
		if !strings.Contains(stdout, it.RequestID) || !strings.Contains(stdout, it.Verdict) {
			t.Fatalf("stdout lacks item %s %s:\n%s", it.RequestID, it.Verdict, stdout)
		}
	}
	// The collection OS must reach the plan. Without the HostOS wiring, the
	// quarantine item is refused as unknown-os.
	quarantines := 0
	for _, it := range s.Body.Items {
		if it.Action != plan.ActionQuarantine {
			continue
		}
		quarantines++
		dest, _ := plan.QuarantineDest(plan.OSWindows, it.Target.FileSHA256)
		if it.Verdict != "needs-approval" || it.TargetOS != plan.OSWindows || !strings.Contains(stdout, fmt.Sprintf("the file moves to %q", dest)) {
			t.Fatalf("quarantine item = %s/%q, want needs-approval/windows with the destination in stdout:\n%s", it.Verdict, it.TargetOS, stdout)
		}
	}
	if quarantines == 0 {
		t.Fatal("the fixture has no quarantine item, so the test proves nothing")
	}
	lg := readFile(t, e.actionLog)
	if n := bytes.Count(lg, []byte("\n")); n != len(s.Body.Items)+1 {
		t.Fatalf("log has %d lines, want the init entry and %d proposals", n, len(s.Body.Items))
	}
	for _, it := range s.Body.Items {
		if !bytes.Contains(lg, []byte(it.RequestID)) {
			t.Fatalf("log lacks request %s", it.RequestID)
		}
	}
}

func TestPlan_RefusesExistingOut(t *testing.T) {
	e := newPlanEnv(t)
	if err := os.WriteFile(e.out, []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runCLI(e.args()); code != exitError || !strings.Contains(stderr, "exists") {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	if string(readFile(t, e.out)) != "kept" {
		t.Fatal("the plan file was replaced")
	}
	if n := bytes.Count(readFile(t, e.actionLog), []byte("\n")); n != 1 {
		t.Fatalf("the action log holds %d entries, want only the init entry", n)
	}
}

func TestPlan_RefusesLogKeyMismatch(t *testing.T) {
	e := newPlanEnv(t)
	other := filepath.Join(e.dir, "other.key")
	mustRun(t, "keygen", "-out", other, "-log")
	args := withFlag(t, e.args(), "-logkey", other)
	if code, _, stderr := runCLI(args); code != exitError || !strings.Contains(stderr, "log_key") {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	if _, err := os.Lstat(e.out); err == nil {
		t.Fatal("a plan was written")
	}
}

func TestPlan_RefusesSameSeed(t *testing.T) {
	e := newPlanEnv(t)
	// The same-seed rule must name itself before the people list check.
	args := withFlag(t, e.args(), "-logkey", e.opKey)
	if code, _, stderr := runCLI(args); code != exitError || !strings.Contains(stderr, "same seed") {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
}

func TestPlan_UsageErrors(t *testing.T) {
	e := newPlanEnv(t)
	base := e.args()
	for i := 1; i < len(base); i += 2 {
		name := base[i]
		t.Run("no "+name, func(t *testing.T) {
			args := append(append([]string{}, base[:i]...), base[i+2:]...)
			if code, _, _ := runCLI(args); code != exitUsage {
				t.Fatalf("exit %d, want %d", code, exitUsage)
			}
		})
	}
	t.Run("bad zip hash", func(t *testing.T) {
		args := e.args()
		args[4] = "ABC"
		if code, _, _ := runCLI(args); code != exitUsage {
			t.Fatalf("exit %d, want %d", code, exitUsage)
		}
	})
	t.Run("extra argument", func(t *testing.T) {
		if code, _, _ := runCLI(append(e.args(), "x")); code != exitUsage {
			t.Fatalf("exit %d, want %d", code, exitUsage)
		}
	})
}

func TestTriagePolicy(t *testing.T) {
	p := triagePolicy()
	if p.Live || p.Stop || len(p.MinConfidence) != 0 || p.WindowLimit != 0 || p.MaxEvidenceAge.Hours() != 24 {
		t.Fatalf("policy = %+v", p)
	}
}

// cleanZip builds a real-shaped collection with no hits, from the
// Velociraptor 0.77.4 layout of internal/assess/fixture_test.go.
func cleanZip(t *testing.T) string {
	t.Helper()
	const rules = `rule Fiach_Benign_Test { strings: $a = "FIACH-BENIGN-TEST-STRING" condition: $a }`
	files := []struct{ name, body string }{
		{"client_info.json", `{"Hostname":"ws-off-17","Fqdn":"ws-off-17.corp.example","HostID":"9e8d7c6b-5a49-4382-8170-6f5e4d3c2b1a","OS":"windows","IsAdmin":true}`},
		{"collection_context.json", fmt.Sprintf(`{"session_id":"F.CLEAN001","request":{"artifacts":["%[1]s"],`+
			`"specs":[{"artifact":"%[1]s","parameters":{"env":[{"key":"Rules","value":%[2]q}]}}]},`+
			`"create_time":1797074254897412226,"total_collected_rows":1,"state":2,`+
			`"query_stats":[{"duration":9,"names_with_response":["%[1]s"],"log_rows":2,"result_rows":1}]}`, assess.Artifact, rules)},
		{"log.json", `{"_ts":1797074254,"level":"DEFAULT","message":"Starting collection of ` + assess.Artifact + `\n"}` + "\n" +
			fmt.Sprintf(`{"_ts":1797074255,"level":"DEFAULT","message":"Collected 1 rows for %s\n"}`, assess.Artifact) + "\n"},
		{"results/" + assess.Artifact + ".json", velociraptor.EndRow},
	}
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
	path := filepath.Join(t.TempDir(), "clean.zip")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPlan_NoItemsExitsClean(t *testing.T) {
	e := newPlanEnvFor(t, cleanZip(t), exitClean)
	code, stdout, stderr := runCLI(e.args())
	if code != exitClean {
		t.Fatalf("exit %d, stdout %s, stderr %s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "(0 items)") {
		t.Fatalf("stdout = %q", stdout)
	}
	if _, err := os.Stat(e.out); err != nil {
		t.Fatalf("an empty plan must still be written: %v", err)
	}
}

// A log that cannot be written must leave no plan file: the plan is
// published only after its proposals are logged.
func TestPlan_LogFailureLeavesNoPlan(t *testing.T) {
	skipIfRoot(t)
	e := newPlanEnv(t)
	if err := os.Chmod(e.actionLog, 0o400); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCLI(e.args())
	if code != exitError || !strings.Contains(stderr, "proposals not fully logged (0 of 2); no plan written") {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	for _, p := range []string{e.out, e.out + ".tmp"} {
		if _, err := os.Lstat(p); err == nil {
			t.Fatalf("%s exists", p)
		}
	}
}

func TestPlan_RefusesExistingTmp(t *testing.T) {
	e := newPlanEnv(t)
	if err := os.WriteFile(e.out+".tmp", []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runCLI(e.args()); code != exitError || !strings.Contains(stderr, "remove this file by hand") {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	if string(readFile(t, e.out+".tmp")) != "kept" {
		t.Fatal("the tmp file was replaced")
	}
}

func TestSameZip(t *testing.T) {
	h := strings.Repeat("a", 64)
	if err := sameZip(h, h); err != nil {
		t.Fatalf("equal hashes: %v", err)
	}
	if err := sameZip(strings.Repeat("b", 64), h); err == nil {
		t.Fatal("different hashes were accepted")
	}
}

func TestPlan_OversizeInventory(t *testing.T) {
	e := newPlanEnv(t)
	big := filepath.Join(e.dir, "big.csv")
	if err := os.WriteFile(big, bytes.Repeat([]byte("x"), asset.MaxInventoryBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	args := e.args()
	for i, a := range args {
		if a == "-inventory" {
			args[i+1] = big
		}
	}
	if code, _, stderr := runCLI(args); code != exitError || !strings.Contains(stderr, "inventory exceeds") {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
}

func TestPlan_BadMaxZipBytes(t *testing.T) {
	e := newPlanEnv(t)
	if code, _, _ := runCLI(append(e.args(), "-max-zip-bytes", "0")); code != exitUsage {
		t.Fatalf("exit %d, want %d", code, exitUsage)
	}
}

func TestKeygen_RefusedRowWritesNoKey(t *testing.T) {
	k := filepath.Join(t.TempDir(), "k")
	code, stdout, stderr := runCLI([]string{"keygen", "-out", k, "-person", "Alex  Operator", "-roles", "operator"})
	if code != exitError || stdout != "" || !strings.Contains(stderr, "loader refuses") {
		t.Fatalf("exit %d, stdout %q, stderr %s", code, stdout, stderr)
	}
	if _, err := os.Lstat(k); err == nil {
		t.Fatal("a key file was written")
	}
}

func skipIfRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root ignores mode 0400, so the log write would not fail")
	}
}

// The log already holds entries from an earlier plan. A read-only log then
// fails to open: the count is 0 of 2, not an underflow.
func TestPlan_LogFailureWithEarlierEntries(t *testing.T) {
	skipIfRoot(t)
	e := newPlanEnv(t)
	first := e.args()
	if code, _, stderr := runCLI(first); code != exitAttention {
		t.Fatalf("first plan: exit %d, %s", code, stderr)
	}
	if err := os.Chmod(e.actionLog, 0o400); err != nil {
		t.Fatal(err)
	}
	second := e.args()
	second[len(second)-1] = filepath.Join(e.dir, "plan2.json")
	code, _, stderr := runCLI(second)
	if code != exitError || !strings.Contains(stderr, "(0 of 2); no plan written") {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	if _, err := os.Lstat(second[len(second)-1]); err == nil {
		t.Fatal("a plan was written")
	}
}

func TestLoggedCount(t *testing.T) {
	cases := []struct {
		name          string
		before, after uint64
		err           error
		want          string
	}{
		{"some", 3, 4, nil, "1 of 2"},
		{"none", 3, 3, nil, "0 of 2"},
		{"log shrank", 3, 1, nil, "count unknown"},
		{"read error", 3, 5, errors.New("read"), "count unknown"},
	}
	for _, c := range cases {
		if got := loggedCount(c.before, c.after, c.err, 2); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// A held lock must stop plan before it writes anything: another writer may
// be appending to the same log.
func TestPlan_HeldLockRefusesAndWritesNothing(t *testing.T) {
	e := newPlanEnv(t)
	if err := os.WriteFile(e.actionLog, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	lock := e.actionLog + ".lock"
	if err := os.WriteFile(lock, []byte("held"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCLI(e.args())
	if code != exitError || !strings.Contains(stderr, "locked") {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	for _, p := range []string{e.out, e.out + ".tmp"} {
		if _, err := os.Lstat(p); err == nil {
			t.Fatalf("%s exists", p)
		}
	}
	if len(readFile(t, e.actionLog)) != 0 {
		t.Fatal("the log changed")
	}
	if string(readFile(t, lock)) != "held" {
		t.Fatal("the lock file changed")
	}
}

// publishPlan must never replace a plan that appeared after the start check.
// The proposals are already logged by then, so the error must say so.
func TestPublishPlan_NeverReplacesExistingOut(t *testing.T) {
	e := newPlanEnv(t)
	if err := os.WriteFile(e.out, []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	logKey, err := actionlog.LoadKey(e.logKey)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := loadChain(e.people, e.customer)
	if err != nil {
		t.Fatal(err)
	}
	people := chain.People
	// A real plan from an earlier run, so Read gives a valid Signed.
	other := e
	other.out = filepath.Join(e.dir, "other.json")
	if code, _, stderr := runCLI(other.args()); code != exitAttention {
		t.Fatalf("plan: exit %d, %s", code, stderr)
	}
	raw := readFile(t, other.out)
	signed, err := plan.Read(raw, people)
	if err != nil {
		t.Fatal(err)
	}
	head, err := publishPlan(e.out, raw, e.actionLog, actionlog.Head{}, logKey, chain, signed, signed.Body.CreatedAt)
	if err == nil || !strings.Contains(err.Error(), "proposals are logged but the plan is not published") {
		t.Fatalf("err = %v", err)
	}
	// The proposals are in the log, so the head must come back with the error.
	_, verifyOut, _ := mustRun(t, e.verifyArgs()...)
	if got := fmt.Sprintf("%d:%s", head.Seq, head.Hash); got != headOf(t, verifyOut) {
		t.Fatalf("head %q, verify head %q", got, headOf(t, verifyOut))
	}
	if string(readFile(t, e.out)) != "kept" {
		t.Fatal("the plan was replaced")
	}
	if _, statErr := os.Lstat(e.out + ".tmp"); statErr == nil {
		t.Fatal("the tmp file remains")
	}
}

// The triage policy must never give Auto, in any build, for a finding that
// passes every other check. The Makefile runs this test with -tags fiach_auto
// too, where the build check no longer hides a wrong policy.
func TestTriagePolicy_NeverAuto(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	const hostKey = "client:C.aabbccddeeff0011"
	f := detect.Finding{
		ID: strings.Repeat("f", 64), HostKey: hostKey,
		Target:       detect.Target{Kind: detect.TargetProcess, PID: 4312, ProcessStart: now.Add(-time.Hour)},
		Rules:        []string{"R"},
		Confidence:   100,
		Sources:      []detect.Source{detect.SourceVelociraptorYARA},
		EvidenceHash: strings.Repeat("e", 64),
		ObservedAt:   now.Add(-time.Minute),
		Proposed:     detect.ActionKillProcess,
	}
	a := asset.Asset{HostKey: hostKey, ID: "WS-OFF-17", Class: asset.ClassIT, InScope: true, Known: true}
	// Positive control: with a window limit the same finding passes every
	// check but the build one, so a wrong triage policy could be seen.
	open := policy.Policy{MaxEvidenceAge: 24 * time.Hour, WindowLimit: 1, MinConfidence: map[detect.ActionKind]int{detect.ActionKillProcess: 1}}
	if d := policy.Decide(f, a, open, policy.WindowState{}, now); d.Reason != policy.ReasonAutoNotBuilt && d.Reason != policy.ReasonAllChecksPassed {
		t.Fatalf("control: reason = %s, want a pass of every check", d.Reason)
	}
	d := policy.Decide(f, a, triagePolicy(), policy.WindowState{}, now)
	if d.Verdict != policy.NeedsApproval {
		t.Fatalf("verdict = %v (%s), want needs-approval", d.Verdict, d.Reason)
	}
	// The policy, not the build tag, holds Auto back.
	if d.Reason == policy.ReasonAutoNotBuilt || d.Reason == policy.ReasonAllChecksPassed {
		t.Fatalf("reason = %s: only the build tag holds Auto back", d.Reason)
	}
}

// logState reads the log bytes, or "<absent>" when no log exists yet.
func logState(t *testing.T, e planEnv) string { return fileState(t, e.actionLog)[e.actionLog] }

func TestPlan_RefusesWithoutReleaseKey(t *testing.T) {
	e := newPlanEnv(t)
	// Positive control first, on a copy of the output name, so the refusal
	// below is the only difference.
	control := e.args()
	control[len(control)-1] = filepath.Join(e.dir, "control.json")
	if code, _, stderr := runCLI(control); code != exitAttention {
		t.Fatalf("control: exit %d, %s", code, stderr)
	}
	before := logState(t, e)

	old := releaseKey
	releaseKey = func() (ed25519.PublicKey, error) { return nil, release.ErrNoKey }
	t.Cleanup(func() { releaseKey = old })

	code, stdout, stderr := runCLI(e.args())
	if code != exitError {
		t.Fatalf("exit %d, want %d", code, exitError)
	}
	if stderr != "fiach plan: this build has no release key\n" {
		t.Fatalf("stderr %q", stderr)
	}
	if stdout != "" {
		t.Fatalf("stdout %q", stdout)
	}
	if _, err := os.Lstat(e.out); err == nil {
		t.Fatal("a plan was written")
	}
	if logState(t, e) != before {
		t.Fatal("the log changed")
	}
}

func TestPlan_RefusesMissingPeopleSig(t *testing.T) {
	e := newPlanEnv(t)
	if err := os.Remove(e.people + ".sig"); err != nil {
		t.Fatal(err)
	}
	before := logState(t, e)
	code, stdout, stderr := runCLI(e.args())
	if code != exitError || !strings.Contains(stderr, "people list signature") {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	if stdout != "" {
		t.Fatalf("stdout %q", stdout)
	}
	if _, err := os.Lstat(e.out); err == nil {
		t.Fatal("a plan was written")
	}
	if logState(t, e) != before {
		t.Fatal("the log changed")
	}
}

func TestPlan_BindsTheCustomer(t *testing.T) {
	e := newPlanEnv(t)
	if code, _, stderr := runCLI(e.args()); code != exitAttention {
		t.Fatalf("exit %d, %s", code, stderr)
	}
	chain, err := loadChain(e.people, e.customer)
	if err != nil {
		t.Fatal(err)
	}
	s, err := plan.Read(readFile(t, e.out), chain.People)
	if err != nil {
		t.Fatal(err)
	}
	if s.Body.CustomerID != "acme-water" || s.Body.CustomerSHA256 != chain.RecordSHA256 {
		t.Fatalf("plan binds %q %q, want acme-water %s", s.Body.CustomerID, s.Body.CustomerSHA256, chain.RecordSHA256)
	}
}

// The probe runs before any write, so a FAT store refuses the plan: no plan
// file, and the log is unchanged.
func TestPlan_RefusesNoHardLinks(t *testing.T) {
	e := newPlanEnv(t)
	before := logState(t, e)
	s := stubLink(t)
	s.fail = true
	code, stdout, stderr := runCLI(e.args())
	if code != exitError || !strings.Contains(stderr, "the case folder must be on a disk that supports hard links (not FAT or exFAT)") {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	if stdout != "" || s.calls == 0 {
		t.Fatalf("stdout %q, link calls %d", stdout, s.calls)
	}
	if _, err := os.Lstat(e.out); err == nil {
		t.Fatal("a plan was written")
	}
	if logState(t, e) != before {
		t.Fatal("the action log changed")
	}
	// Positive control: the same command succeeds once links work.
	s.fail = false
	if code, _, stderr := runCLI(e.args()); code != exitAttention {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
}

// stubAppend replaces appendProposals for one test. It appends the first
// `keep` proposals through the real code, then fails.
func stubAppend(t *testing.T, keep int) {
	t.Helper()
	orig := appendProposals
	appendProposals = func(l *actionlog.Log, s plan.Signed, at time.Time) error {
		part := s
		part.Body.Items = s.Body.Items[:keep]
		if err := orig(l, part, at); err != nil {
			return err
		}
		return errors.New("stub: append failed")
	}
	t.Cleanup(func() { appendProposals = orig })
}

// publishInputs gives publishPlan its arguments from a plan that an earlier
// run wrote to another file, so Read returns a valid Signed.
func publishInputs(t *testing.T, e planEnv) ([]byte, ed25519.PrivateKey, trust.Chain, plan.Signed) {
	t.Helper()
	logKey, err := actionlog.LoadKey(e.logKey)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := loadChain(e.people, e.customer)
	if err != nil {
		t.Fatal(err)
	}
	other := e
	other.out = filepath.Join(e.dir, "other.json")
	if code, _, stderr := runCLI(other.args()); code != exitAttention {
		t.Fatalf("plan: exit %d, %s", code, stderr)
	}
	raw := readFile(t, other.out)
	signed, err := plan.Read(raw, chain.People)
	if err != nil {
		t.Fatal(err)
	}
	if len(signed.Body.Items) < 2 {
		t.Fatalf("%d items, the test needs at least 2", len(signed.Body.Items))
	}
	return raw, logKey, chain, signed
}

// Some proposals reached the log, then the append failed. The log changed, so
// publishPlan must return the head that the log now has.
func TestPublishPlan_PartialLogReturnsHead(t *testing.T) {
	e := newPlanEnv(t)
	raw, logKey, chain, signed := publishInputs(t, e)
	stubAppend(t, 1)
	head, err := publishPlan(e.out, raw, e.actionLog, actionlog.Head{}, logKey, chain, signed, signed.Body.CreatedAt)
	if err == nil || !strings.Contains(err.Error(), "(1 of 2)") {
		t.Fatalf("err = %v", err)
	}
	_, verifyOut, _ := mustRun(t, e.verifyArgs()...)
	if got := fmt.Sprintf("%d:%s", head.Seq, head.Hash); got != headOf(t, verifyOut) {
		t.Fatalf("head %q, verify head %q", got, headOf(t, verifyOut))
	}
	for _, p := range []string{e.out, e.out + ".tmp"} {
		if _, statErr := os.Lstat(p); statErr == nil {
			t.Fatalf("%q exists", p)
		}
	}
}

// Positive control: when nothing reached the log, the head stays empty. A
// test that always returned a head would also pass the test above.
func TestPublishPlan_NoneLoggedReturnsNoHead(t *testing.T) {
	e := newPlanEnv(t)
	raw, logKey, chain, signed := publishInputs(t, e)
	orig := appendProposals
	appendProposals = func(*actionlog.Log, plan.Signed, time.Time) error { return errors.New("stub: append failed") }
	t.Cleanup(func() { appendProposals = orig })
	head, err := publishPlan(e.out, raw, e.actionLog, actionlog.Head{}, logKey, chain, signed, signed.Body.CreatedAt)
	if err == nil || !strings.Contains(err.Error(), "(0 of 2)") {
		t.Fatalf("err = %v", err)
	}
	if head.Seq != 0 {
		t.Fatalf("head %+v, want none", head)
	}
}

// At command level, the head line must reach stdout when the log changed.
func TestPlan_PartialLogPrintsHead(t *testing.T) {
	e := newPlanEnv(t)
	stubAppend(t, 1)
	code, stdout, stderr := runCLI(e.args())
	if code != exitError || !strings.Contains(stderr, "(1 of 2)") {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	_, verifyOut, _ := mustRun(t, e.verifyArgs()...)
	if headOf(t, stdout) != headOf(t, verifyOut) {
		t.Fatalf("plan head %q, verify head %q", headOf(t, stdout), headOf(t, verifyOut))
	}
}

// stubSyncDir replaces syncDir for one test. It fails every call.
func stubSyncDir(t *testing.T) {
	t.Helper()
	orig := syncDir
	// A real *os.PathError, as Sync and Open give, so it prints the folder raw.
	syncDir = func(dir string) error {
		return &os.PathError{Op: "sync", Path: dir, Err: errors.New("stub: sync failed")}
	}
	t.Cleanup(func() { syncDir = orig })
}

// stubLockRemoval makes the lock return an unlock that fails and leaves the
// lock file, as a real removal failure does. The error is a real
// *os.PathError, as os.Remove gives, so it prints the lock path raw.
func stubLockRemoval(t *testing.T) {
	t.Helper()
	orig := lockLog
	lockLog = func(path string) (func() error, error) {
		unlock, err := orig(path)
		if err != nil {
			return nil, err
		}
		return func() error {
			return errors.Join(&os.PathError{Op: "remove", Path: actionlog.LockPath(path), Err: errors.New("stub: unlock failed")}, unlock())
		}, nil
	}
	t.Cleanup(func() { lockLog = orig })
}

const loggedText = "and the proposals are logged"
const zeroText = "and the plan has no items, so no proposal was logged"

func TestPlan_FolderSyncFailureNamesTheState(t *testing.T) {
	e := newPlanEnv(t)
	stubSyncDir(t)
	code, stdout, stderr := runCLI(e.args())
	want := fmt.Sprintf("plan is published at %q %s, but the folder sync failed", e.out, loggedText)
	if code != exitError || !strings.Contains(stderr, want) {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	if !headLine.MatchString(stdout) {
		t.Fatalf("stdout holds no head line: %q", stdout)
	}
	if _, err := os.Stat(e.out); err != nil {
		t.Fatalf("the plan must exist: %v", err)
	}
}

// With no items no proposal is logged, so the message must not say it is.
func TestPlan_FolderSyncFailureWithNoItems(t *testing.T) {
	e := newPlanEnvFor(t, cleanZip(t), exitClean)
	stubSyncDir(t)
	code, stdout, stderr := runCLI(e.args())
	want := fmt.Sprintf("plan is published at %q %s, but the folder sync failed", e.out, zeroText)
	if code != exitError || !strings.Contains(stderr, want) {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	if strings.Contains(stderr, "proposals are logged") {
		t.Fatalf("stderr claims logged proposals: %s", stderr)
	}
	if !headLine.MatchString(stdout) {
		t.Fatalf("stdout holds no head line: %q", stdout)
	}
}

func TestPlan_LockRemovalFailureNamesTheLock(t *testing.T) {
	e := newPlanEnv(t)
	stubLockRemoval(t)
	code, stdout, stderr := runCLI(e.args())
	want := fmt.Sprintf("plan is published at %q %s, but the log lock was not removed: remove %q before the next plan or respond",
		e.out, loggedText, e.actionLog+".lock")
	if code != exitError || !strings.Contains(stderr, want) {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	if !headLine.MatchString(stdout) {
		t.Fatalf("stdout holds no head line: %q", stdout)
	}
}

func TestPlan_LockRemovalFailureWithNoItems(t *testing.T) {
	e := newPlanEnvFor(t, cleanZip(t), exitClean)
	stubLockRemoval(t)
	code, stdout, stderr := runCLI(e.args())
	want := fmt.Sprintf("plan is published at %q %s, but the log lock was not removed", e.out, zeroText)
	if code != exitError || !strings.Contains(stderr, want) || strings.Contains(stderr, "proposals are logged") {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	if !headLine.MatchString(stdout) {
		t.Fatalf("stdout holds no head line: %q", stdout)
	}
}

// A link failure with zero items must not say that proposals are logged.
func TestPublishPlan_LinkFailureWithNoItems(t *testing.T) {
	e := newPlanEnv(t)
	raw, logKey, chain, signed := publishInputs(t, e)
	withItems := signed
	signed.Body.Items = nil
	if err := os.WriteFile(e.out, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := publishPlan(e.out, raw, e.actionLog, actionlog.Head{}, logKey, chain, signed, signed.Body.CreatedAt)
	if err == nil || !strings.Contains(err.Error(), "no proposals were logged (the plan has no items)") ||
		!strings.Contains(err.Error(), "this plan was not written and the log holds no request ID for it") ||
		strings.Contains(err.Error(), "no plan file exists") ||
		strings.Contains(err.Error(), "proposals are logged") {
		t.Fatalf("err = %v", err)
	}
	// Control: with items, the same failure says that proposals are logged.
	_, err = publishPlan(e.out, raw, e.actionLog, actionlog.Head{}, logKey, chain, withItems, withItems.Body.CreatedAt)
	if err == nil || !strings.Contains(err.Error(), "proposals are logged") ||
		!strings.Contains(err.Error(), "this plan was not written and the request IDs in the log have no plan file from this run") {
		t.Fatalf("control: err = %v", err)
	}
}

func TestPlan_CorruptLogRefuses(t *testing.T) {
	e := newPlanEnv(t)
	// Control: the fixture log passes.
	control := e.args()
	control[len(control)-1] = filepath.Join(e.dir, "control.json")
	if code, _, stderr := runCLI(control); code != exitAttention {
		t.Fatalf("control: exit %d, %s", code, stderr)
	}
	b := readFile(t, e.actionLog)
	b[len(b)/2] ^= 0x01
	if err := os.WriteFile(e.actionLog, b, 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCLI(e.args())
	if code != exitError || !strings.Contains(stderr, "action log does not verify") {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	if _, err := os.Lstat(e.out); err == nil {
		t.Fatal("a plan was written")
	}
}

func TestPlan_EmptyLogRefuses(t *testing.T) {
	e := newPlanEnv(t)
	if err := os.WriteFile(e.actionLog, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCLI(e.args())
	if code != exitError || !strings.Contains(stderr, "action log does not verify") || !strings.Contains(stderr, "trust: log init refused") {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
}

// A row added after signing is refused: the inventory no longer matches the
// custodian signature, so plan has no rejected row to warn about.
func TestPlan_UnsignedRowAddedRefused(t *testing.T) {
	e := newPlanEnv(t)
	inv := string(readFile(t, fixtureInv)) + "BAD-1,,bad.example,NOT-A-ZONE,no,yes,\n"
	if err := os.WriteFile(e.inv, []byte(inv), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCLI(e.args())
	if code != exitError || !strings.Contains(stderr, "changed since it was signed") {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	// Control: the signed fixture copy gives no refusal.
	e2 := newPlanEnv(t)
	if code, _, stderr := runCLI(e2.args()); code != exitAttention || strings.Contains(stderr, "rejected") {
		t.Fatalf("control: exit %d, stderr %s", code, stderr)
	}
}

// runPlan verifies the log first, so this guards the window in which the log
// is emptied after that check and before publishPlan takes the lock.
func TestPublishPlan_RefusesAnEmptyLog(t *testing.T) {
	e := newPlanEnv(t)
	raw, logKey, chain, signed := publishInputs(t, e)
	if err := os.WriteFile(e.actionLog, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := publishPlan(e.out, raw, e.actionLog, actionlog.Head{}, logKey, chain, signed, signed.Body.CreatedAt)
	if err == nil || !strings.Contains(err.Error(), "action log does not verify") || !strings.Contains(err.Error(), "trust: log init refused") {
		t.Fatalf("err = %v", err)
	}
	// Without the check, publishPlan appends to the empty log and fails
	// only afterwards, so the log must still be empty.
	if got := readFile(t, e.actionLog); len(got) != 0 {
		t.Fatalf("the log holds %d bytes, want 0", len(got))
	}
	for _, p := range []string{e.out, e.out + ".tmp"} {
		if _, statErr := os.Lstat(p); statErr == nil {
			t.Fatalf("%s exists", p)
		}
	}
}

// stubRemoveFile makes the tmp removal fail and leave the file.
func stubRemoveFile(t *testing.T) {
	t.Helper()
	orig := removeFile
	removeFile = func(path string) error {
		return &os.PathError{Op: "remove", Path: path, Err: errors.New("stub: remove failed")}
	}
	t.Cleanup(func() { removeFile = orig })
}

// The plan name comes from the operator, so a hostile name must reach the
// message in the %q form only. U+202E is a right-to-left override.
func TestPublishPlan_TmpRemovalFailureNamed(t *testing.T) {
	const hostile = "plan\u202e\ngpj.json"
	e := newPlanEnv(t)
	e.out = filepath.Join(e.dir, hostile)
	stubRemoveFile(t)
	code, stdout, stderr := runCLI(e.args())
	want := fmt.Sprintf("plan is published at %q %s, but removing the tmp file %q failed: stub: remove failed", e.out, loggedText, e.out+".tmp")
	if code != exitError || !strings.Contains(stderr, want) {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	// Control: the same check finds the raw name in a message built with %s.
	rawMsg := fmt.Sprintf("removing the tmp file %s failed", e.out+".tmp")
	if !strings.Contains(rawMsg, hostile) {
		t.Fatal("control: the raw-name check cannot match a raw message")
	}
	if strings.Contains(stderr, hostile) {
		t.Fatalf("stderr holds the raw plan name: %q", stderr)
	}
	if !headLine.MatchString(stdout) {
		t.Fatalf("stdout holds no head line: %q", stdout)
	}
	// The plan is published, and the stub left the tmp file.
	for _, p := range []string{e.out, e.out + ".tmp"} {
		if _, err := os.Lstat(p); err != nil {
			t.Fatalf("%q must exist: %v", p, err)
		}
	}
}

// stubCorruptingAppend replaces appendProposals for one test. It adds a
// bad line to the log, so the log does not verify after the append.
func stubCorruptingAppend(t *testing.T, logPath string) {
	t.Helper()
	orig := appendProposals
	appendProposals = func(*actionlog.Log, plan.Signed, time.Time) error {
		f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600) //nolint:gosec // G304: the test log path.
		if err != nil {
			return err
		}
		_, werr := f.WriteString("not a log entry\n")
		return errors.Join(werr, f.Close())
	}
	t.Cleanup(func() { appendProposals = orig })
}

// A log that does not verify after the proposals must leave no plan and no
// tmp file. With no items the text must not claim a logged proposal.
func TestPublishPlan_NoItemsLogFailsVerifyAfter(t *testing.T) {
	for _, tc := range []struct {
		name    string
		noItems bool
		want    string
		deny    string
	}{
		{"no items", true, "no proposals were logged (the plan has no items) but the log does not verify afterwards; no plan written", "proposals are logged"},
		// Control: the same failure with items says that proposals are logged.
		{"items", false, "proposals are logged but the log does not verify afterwards; no plan written", "the plan has no items"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newPlanEnv(t)
			raw, logKey, chain, signed := publishInputs(t, e)
			if tc.noItems {
				signed.Body.Items = nil
			}
			stubCorruptingAppend(t, e.actionLog)
			head, err := publishPlan(e.out, raw, e.actionLog, actionlog.Head{}, logKey, chain, signed, signed.Body.CreatedAt)
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), tc.deny) {
				t.Fatalf("err = %v", err)
			}
			if head.Seq != 0 {
				t.Fatalf("head = %+v, want none", head)
			}
			for _, p := range []string{e.out, e.out + ".tmp"} {
				if _, statErr := os.Lstat(p); statErr == nil {
					t.Fatalf("%s exists", p)
				}
			}
		})
	}
}

// The link error is an *os.LinkError, and its text holds both raw paths. The
// message must name them with %q only.
func TestPublishPlan_LinkFailureEscapesPaths(t *testing.T) {
	const hostile = "plan\u202e\ngpj.json"
	e := newPlanEnv(t)
	e.out = filepath.Join(e.dir, hostile)
	raw, logKey, chain, signed := publishInputs(t, e)
	if err := os.WriteFile(e.out, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := publishPlan(e.out, raw, e.actionLog, actionlog.Head{}, logKey, chain, signed, signed.Body.CreatedAt)
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("%q was not written (", e.out)) {
		t.Fatalf("err = %v", err)
	}
	// checkEscaped holds the control: its raw-name check finds a raw path.
	checkEscaped(t, err.Error(), hostile, e.out)
}

// hostileName holds a right-to-left override and a newline. A raw copy in a
// message can hide the real name from the reader.
const hostileName = "evil\u202e\ngpj"

// copyFile copies a file, for a hostile-named copy of the log.
func copyFile(t *testing.T, from, to string) {
	t.Helper()
	if err := os.WriteFile(to, readFile(t, from), 0o600); err != nil {
		t.Fatal(err)
	}
}

// checkEscaped fails when msg holds a raw hostile name, or lacks the %q form
// of each named path. The control shows that the raw check can fail: the
// same hostile name printed with %s through a real *os.PathError is found.
func checkEscaped(t *testing.T, msg string, hostile string, named ...string) {
	t.Helper()
	raw := (&os.PathError{Op: "remove", Path: "/x/" + hostile, Err: errors.New("e")}).Error()
	if !strings.Contains(raw, hostile) {
		t.Fatal("control: the raw-name check cannot match a raw PathError")
	}
	if strings.Contains(msg, hostile) {
		t.Fatalf("message holds the raw hostile name: %q", msg)
	}
	for _, n := range named {
		if !strings.Contains(msg, fmt.Sprintf("%q", n)) {
			t.Fatalf("message lacks %q: %q", n, msg)
		}
	}
}

// The tmp removal error joins the main error, so the tmp path must be escaped
// there too. Each case reaches one Join site in publishPlan.
func TestPublishPlan_TmpRemovalJoinSitesEscapeThePath(t *testing.T) {
	cases := map[string]func(t *testing.T, e planEnv){
		"proposals not logged": func(t *testing.T, _ planEnv) { stubAppend(t, 1) },
		"log fails verify":     func(t *testing.T, e planEnv) { stubCorruptingAppend(t, e.actionLog) },
		"link fails": func(t *testing.T, e planEnv) {
			if err := os.WriteFile(e.out, []byte("existing"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			e := newPlanEnv(t)
			raw, logKey, chain, signed := publishInputs(t, e)
			e.out = filepath.Join(e.dir, "plan"+hostileName+".json")
			setup(t, e)
			stubRemoveFile(t)
			_, err := publishPlan(e.out, raw, e.actionLog, actionlog.Head{}, logKey, chain, signed, signed.Body.CreatedAt)
			if err == nil {
				t.Fatal("no error")
			}
			checkEscaped(t, err.Error(), hostileName, e.out+".tmp")
			if !strings.Contains(err.Error(), "stub: remove failed") {
				t.Fatalf("the removal failure is missing: %q", err)
			}
		})
	}
}

// The text must follow the removal result: "is removed" is false when the
// removal failed. Control: a good removal says it is removed.
func TestPublishPlan_LinkFailureTmpText(t *testing.T) {
	for _, failRemove := range []bool{true, false} {
		t.Run(fmt.Sprintf("failRemove=%v", failRemove), func(t *testing.T) {
			e := newPlanEnv(t)
			raw, logKey, chain, signed := publishInputs(t, e)
			if err := os.WriteFile(e.out, []byte("existing"), 0o600); err != nil {
				t.Fatal(err)
			}
			if failRemove {
				stubRemoveFile(t)
			}
			_, err := publishPlan(e.out, raw, e.actionLog, actionlog.Head{}, logKey, chain, signed, signed.Body.CreatedAt)
			if err == nil {
				t.Fatal("no error")
			}
			removed := strings.Contains(err.Error(), "the tmp file is removed")
			notRemoved := strings.Contains(err.Error(), "the tmp file is not removed")
			if failRemove && (removed || !notRemoved) {
				t.Fatalf("failed removal: %v", err)
			}
			if !failRemove && (!removed || notRemoved) {
				t.Fatalf("control, good removal: %v", err)
			}
		})
	}
}

// The unlock error is a *os.PathError for the lock, so the lock path must
// appear once, in the %q form.
func TestPublishPlan_UnlockFailureEscapesTheLockPath(t *testing.T) {
	for _, publish := range []bool{true, false} {
		t.Run(fmt.Sprintf("publish=%v", publish), func(t *testing.T) {
			e := newPlanEnv(t)
			raw, logKey, chain, signed := publishInputs(t, e)
			hostileLog := filepath.Join(e.dir, "log"+hostileName+".jsonl")
			copyFile(t, e.actionLog, hostileLog)
			e.actionLog = hostileLog
			if !publish {
				if err := os.WriteFile(e.out, []byte("existing"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			stubLockRemoval(t)
			_, err := publishPlan(e.out, raw, e.actionLog, actionlog.Head{}, logKey, chain, signed, signed.Body.CreatedAt)
			if err == nil {
				t.Fatal("no error")
			}
			checkEscaped(t, err.Error(), hostileName, actionlog.LockPath(e.actionLog))
		})
	}
}

// A run after a failed tmp removal finds the tmp file, and writeNew fails
// with a *os.PathError for the tmp path.
func TestPublishPlan_WriteNewFailureEscapesTheTmpPath(t *testing.T) {
	e := newPlanEnv(t)
	raw, logKey, chain, signed := publishInputs(t, e)
	e.out = filepath.Join(e.dir, "plan"+hostileName+".json")
	if err := os.WriteFile(e.out+".tmp", []byte("left over"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := publishPlan(e.out, raw, e.actionLog, actionlog.Head{}, logKey, chain, signed, signed.Body.CreatedAt)
	if err == nil {
		t.Fatal("no error")
	}
	checkEscaped(t, err.Error(), hostileName, e.out+".tmp")
}

// The folder sync error is a *os.PathError for the folder.
func TestPublishPlan_SyncFailureEscapesTheFolder(t *testing.T) {
	e := newPlanEnv(t)
	raw, logKey, chain, signed := publishInputs(t, e)
	dir := filepath.Join(e.dir, "dir"+hostileName)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	e.out = filepath.Join(dir, "plan.json")
	stubSyncDir(t)
	_, err := publishPlan(e.out, raw, e.actionLog, actionlog.Head{}, logKey, chain, signed, signed.Body.CreatedAt)
	if err == nil {
		t.Fatal("no error")
	}
	checkEscaped(t, err.Error(), hostileName, dir)
}
