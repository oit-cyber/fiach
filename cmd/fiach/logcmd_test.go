package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/oit-cyber/fiach/internal/actionlog"
)

var headLine = regexp.MustCompile(`(?m)^Log head: ([1-9][0-9]*) ([0-9a-f]{64})$`)

// headOf returns the "N:HASH" form of the head line in out.
func headOf(t *testing.T, out string) string {
	t.Helper()
	m := headLine.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no head line in %q", out)
	}
	return m[1] + ":" + m[2]
}

// initArgs is `log init` for the planEnv. The people list that
// newPlanEnvPeople makes names the log key, so the env log key fits.
func (e planEnv) initArgs() []string {
	return []string{"log", "init", "-actionlog", e.actionLog, "-logkey", e.logKey, "-people", e.people, "-customer", e.customer}
}

func (e planEnv) verifyArgs(extra ...string) []string {
	return append([]string{"log", "verify", "-actionlog", e.actionLog, "-people", e.people, "-customer", e.customer}, extra...)
}

// newBareEnv is a planEnv whose log does not exist yet.
func newBareEnv(t *testing.T) planEnv {
	t.Helper()
	e := newPlanEnv(t)
	if err := os.Remove(e.actionLog); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestLogInit_RefusesExisting(t *testing.T) {
	e := newBareEnv(t)
	code, stdout, stderr := runCLI(e.initArgs())
	if code != exitClean {
		t.Fatalf("first init: exit %d, %s", code, stderr)
	}
	if !strings.HasPrefix(headOf(t, stdout), "1:") {
		t.Fatalf("head after init: %q", stdout)
	}
	before := readFile(t, e.actionLog)
	code, stdout, stderr = runCLI(e.initArgs())
	if code != exitError || !strings.Contains(stderr, "exists") || stdout != "" {
		t.Fatalf("second init: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if string(readFile(t, e.actionLog)) != string(before) {
		t.Fatal("the refused init changed the log")
	}
	if _, err := os.Lstat(e.actionLog + ".lock"); err == nil {
		t.Fatal("the refused init left the lock")
	}
}

func TestLogInit_RefusesWrongKey(t *testing.T) {
	e := newBareEnv(t)
	other := filepath.Join(e.dir, "other.key")
	mustRun(t, "keygen", "-log", "-out", other)
	code, _, stderr := runCLI(withFlag(t, e.initArgs(), "-logkey", other))
	if code != exitError || !strings.Contains(stderr, "log_key of the people list") {
		t.Fatalf("exit %d, %s", code, stderr)
	}
	if _, err := os.Lstat(e.actionLog); err == nil {
		t.Fatal("a refused init made a log")
	}
	// Positive control: the right key makes the log.
	mustRun(t, e.initArgs()...)
}

func TestLogInit_UsageErrors(t *testing.T) {
	for name, args := range map[string][]string{
		"no subcommand": {"log"},
		"unknown":       {"log", "rotate"},
		"init no flags": {"log", "init"},
		"init extra":    {"log", "init", "-actionlog", "g", "-logkey", "j", "-people", "l", "-customer", "r", "x"},
		"verify none":   {"log", "verify"},
	} {
		t.Run(name, func(t *testing.T) {
			if code, _, _ := runCLI(args); code != exitUsage {
				t.Fatalf("exit %d, want %d", code, exitUsage)
			}
		})
	}
}

func TestLogVerify_Counts(t *testing.T) {
	e := newRespondEnv(t)
	s := e.planWith(t, e.inv, e.out)
	item := firstNeedingApproval(t, s)
	token := filepath.Join(e.dir, "token.json")
	mustRun(t, e.approveArgs(e.out, e.inv, e.samKey, item.RequestID, token)...)
	_, respondOut, _ := mustRun(t, e.respondArgs(e.out, token)...)

	_, stdout, _ := mustRun(t, e.verifyArgs()...)
	want := "init 1\nproposal " + strconv.Itoa(len(s.Body.Items)) + "\nintent 1\nresult 1\n"
	if !strings.HasPrefix(stdout, want) {
		t.Fatalf("verify output %q, want prefix %q", stdout, want)
	}
	if !headLine.MatchString(stdout) {
		t.Fatalf("no head line in %q", stdout)
	}
	// respond prints the head after its last append, and verify agrees.
	if headOf(t, respondOut) != headOf(t, stdout) {
		t.Fatalf("respond head %q, verify head %q", headOf(t, respondOut), headOf(t, stdout))
	}
}

func TestLogVerify_HeadMismatch(t *testing.T) {
	e := newPlanEnv(t)
	if code, _, stderr := runCLI(e.args()); code != exitAttention {
		t.Fatalf("plan: exit %d, %s", code, stderr)
	}
	_, stdout, _ := mustRun(t, e.verifyArgs()...)
	head := headOf(t, stdout)
	// Positive control: the right head verifies.
	mustRun(t, e.verifyArgs("-head", head)...)

	lines := strings.SplitAfter(string(readFile(t, e.actionLog)), "\n")
	lines = lines[:len(lines)-1] // SplitAfter leaves an empty last element
	if len(lines) < 3 {
		t.Fatalf("setup: log has %d lines", len(lines))
	}
	cut := e
	cut.actionLog = filepath.Join(e.dir, "cut.log")
	if err := os.WriteFile(cut.actionLog, []byte(strings.Join(lines[:len(lines)-1], "")), 0o600); err != nil {
		t.Fatal(err)
	}
	// Positive control: the cut log verifies when no head is named.
	mustRun(t, cut.verifyArgs()...)
	if code, _, stderr := runCLI(cut.verifyArgs("-head", head)); code != exitError || stderr == "" {
		t.Fatalf("cut log: exit %d, stderr %q", code, stderr)
	}

	n, hash, _ := strings.Cut(head, ":")
	flipped := "0"
	if hash[0] == '0' {
		flipped = "1"
	}
	if code, _, stderr := runCLI(e.verifyArgs("-head", n+":"+flipped+hash[1:])); code != exitError || stderr == "" {
		t.Fatalf("changed hash: exit %d, stderr %q", code, stderr)
	}
}

func TestLogVerify_BadHeadIsUsage(t *testing.T) {
	e := newPlanEnv(t)
	good := strings.Repeat("a", 64)
	for name, h := range map[string]string{
		"no colon":     "1" + good,
		"zero seq":     "0:" + good,
		"upper hex":    "1:" + strings.ToUpper(good),
		"short hash":   "1:abc",
		"not a number": "x:" + good,
		"empty":        "",
	} {
		t.Run(name, func(t *testing.T) {
			if code, _, _ := runCLI(e.verifyArgs("-head", h)); code != exitUsage {
				t.Fatalf("exit %d, want %d", code, exitUsage)
			}
		})
	}
}

// writeLog makes a log at path, signed with the env log key, whose first
// entry is first (nil for none), then a proposal.
func writeLog(t *testing.T, e planEnv, path string, first func(*actionlog.Log)) {
	t.Helper()
	key, err := actionlog.LoadKey(e.logKey)
	if err != nil {
		t.Fatal(err)
	}
	l, err := actionlog.Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if first != nil {
		first(l)
	}
	if _, err := l.Append(actionlog.KindProposal, fixedNow(), map[string]string{"request_id": "r1"}); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestLogVerify_RefusesLogWithoutInit(t *testing.T) {
	e := newPlanEnv(t)
	bare := filepath.Join(e.dir, "noinit.log")
	writeLog(t, e, bare, nil)
	noInit := e
	noInit.actionLog = bare
	if code, _, stderr := runCLI(noInit.verifyArgs()); code != exitError || !strings.Contains(stderr, "init") {
		t.Fatalf("exit %d, %s", code, stderr)
	}
	// Positive control: the env log starts with init and verifies.
	mustRun(t, e.verifyArgs()...)
	// A missing log is also refused.
	noInit.actionLog = filepath.Join(e.dir, "missing.log")
	if code, _, _ := runCLI(noInit.verifyArgs()); code != exitError {
		t.Fatalf("missing log: exit %d", code)
	}
	if _, err := os.Lstat(noInit.actionLog); err == nil {
		t.Fatal("verify made a log")
	}
}

func TestPlan_RefusesMissingLog(t *testing.T) {
	e := newBareEnv(t)
	code, stdout, stderr := runCLI(e.args())
	const advice = "copy the customer's existing log into the case folder; run fiach log init only for a new customer, because a new log starts a new head chain"
	if code != exitError || !strings.Contains(stderr, "does not exist") || !strings.Contains(stderr, advice) || stdout != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	for _, p := range []string{e.actionLog, e.actionLog + ".lock", e.out, e.out + ".tmp"} {
		if _, err := os.Lstat(p); err == nil {
			t.Fatalf("a refused plan left %s", filepath.Base(p))
		}
	}
	// Positive control: after log init the same plan runs.
	mustRun(t, e.initArgs()...)
	if code, _, stderr := runCLI(e.args()); code != exitAttention {
		t.Fatalf("control: exit %d, %s", code, stderr)
	}
}

func TestPlan_RefusesForeignLog(t *testing.T) {
	e := newRespondEnv(t)
	customerB, peopleB, invB := e.otherCustomer(t)
	if err := os.Remove(e.actionLog); err != nil {
		t.Fatal(err)
	}
	// The log is initialised for customer b: same log key, other customer.
	mustRun(t, withFlag(t, withFlag(t, e.initArgs(), "-customer", customerB), "-people", peopleB)...)
	before := readFile(t, e.actionLog)
	code, _, stderr := runCLI(e.args())
	if code != exitError || !strings.Contains(stderr, "init") {
		t.Fatalf("exit %d, %s", code, stderr)
	}
	if string(readFile(t, e.actionLog)) != string(before) {
		t.Fatal("the refused plan changed the log")
	}
	for _, p := range []string{e.out, e.out + ".tmp", e.actionLog + ".lock"} {
		if _, err := os.Lstat(p); err == nil {
			t.Fatalf("a refused plan left %s", filepath.Base(p))
		}
	}
	// Positive control: customer b's own files plan against this log.
	args := withFlag(t, withFlag(t, withFlag(t, e.args(), "-customer", customerB), "-people", peopleB), "-inventory", invB)
	if code, _, stderr := runCLI(args); code != exitAttention {
		t.Fatalf("control: exit %d, %s", code, stderr)
	}
}

func TestPlan_PrintsHead(t *testing.T) {
	e := newPlanEnv(t)
	code, stdout, stderr := runCLI(e.args())
	if code != exitAttention {
		t.Fatalf("exit %d, %s", code, stderr)
	}
	_, verifyOut, _ := mustRun(t, e.verifyArgs()...)
	if headOf(t, stdout) != headOf(t, verifyOut) {
		t.Fatalf("plan head %q, verify head %q", headOf(t, stdout), headOf(t, verifyOut))
	}
}
