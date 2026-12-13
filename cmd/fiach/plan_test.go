package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/oit-cyber/fiach/internal/actionlog"
	"github.com/oit-cyber/fiach/internal/approval"
	"github.com/oit-cyber/fiach/internal/plan"
	"github.com/oit-cyber/fiach/internal/report"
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
}

func newPlanEnv(t *testing.T) planEnv {
	t.Helper()
	dir := t.TempDir()
	e := planEnv{
		dir: dir, store: filepath.Join(dir, "store"), people: filepath.Join(dir, "people.csv"),
		opKey: filepath.Join(dir, "op.key"), logKey: filepath.Join(dir, "log.key"),
		actionLog: filepath.Join(dir, "action.log"), out: filepath.Join(dir, "plan.json"),
	}
	rep := filepath.Join(dir, "report")
	args := []string{"assess", "-zip", fixtureZip, "-asset-id", "WS-OFF-17", "-inventory", fixtureInv,
		"-collector-sha256", collectorHex, "-evidence", e.store, "-out", rep}
	if code, _, stderr := runCLI(args); code != exitAttention {
		t.Fatalf("assess: exit %d, %s", code, stderr)
	}
	var r report.Report
	if err := json.Unmarshal(readFile(t, filepath.Join(rep, "report.json")), &r); err != nil {
		t.Fatal(err)
	}
	e.zipSHA = r.Collection.ZipSHA256

	_, row, _ := mustRun(t, "keygen", "-out", e.opKey, "-person", "Alex Operator", "-roles", "operator")
	_, logLine, _ := mustRun(t, "keygen", "-out", e.logKey, "-log")
	list := "format,fiach.people.v1\n" + logLine + "key_id,person,roles,public_key_hex\n" + row
	if err := os.WriteFile(e.people, []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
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
		"-inventory", fixtureInv, "-people", e.people, "-key", e.opKey,
		"-actionlog", e.actionLog, "-logkey", e.logKey, "-out", e.out}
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
	lg := readFile(t, e.actionLog)
	if n := bytes.Count(lg, []byte("\n")); n != len(s.Body.Items) {
		t.Fatalf("log has %d lines, want %d", n, len(s.Body.Items))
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
	if _, err := os.Lstat(e.actionLog); err == nil {
		t.Fatal("the action log was written")
	}
}

func TestPlan_RefusesLogKeyMismatch(t *testing.T) {
	e := newPlanEnv(t)
	other := filepath.Join(e.dir, "other.key")
	mustRun(t, "keygen", "-out", other, "-log")
	args := e.args()
	args[len(args)-3] = other // the -logkey value
	if code, _, stderr := runCLI(args); code != exitError || !strings.Contains(stderr, "log_key") {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	if _, err := os.Lstat(e.out); err == nil {
		t.Fatal("a plan was written")
	}
}

func TestPlan_RefusesSameSeed(t *testing.T) {
	e := newPlanEnv(t)
	args := e.args()
	// The same-seed rule must name itself before the people list check.
	args[len(args)-3] = e.opKey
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
