package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/oit-cyber/fiach/internal/actionlog"
	"github.com/oit-cyber/fiach/internal/approval"
	"github.com/oit-cyber/fiach/internal/plan"
	"github.com/oit-cyber/fiach/internal/respond"
	"github.com/oit-cyber/fiach/internal/sshsig/sshsigtest"
	"github.com/oit-cyber/fiach/internal/trust"
)

// respondEnv is a planEnv whose people list has three keys: Alex the
// operator, Alex again as an approver (a second key for the same person) and
// Sam the approver.
type respondEnv struct {
	planEnv
	alexApprover, samKey string
}

func newRespondEnv(t *testing.T) respondEnv {
	t.Helper()
	extra := []planPerson{
		{"alex2.key", "Alex Operator", "approver"},
		{"sam.key", "Sam Approver", "approver"},
	}
	e := respondEnv{planEnv: newPlanEnvPeople(t, fixtureZip, exitAttention, extra)}
	e.alexApprover = filepath.Join(e.dir, "alex2.key")
	e.samKey = filepath.Join(e.dir, "sam.key")
	return e
}

// otInventory is the fixture inventory with the host classed OT.
func (e respondEnv) otInventory(t *testing.T) string {
	t.Helper()
	body := string(readFile(t, fixtureInv))
	itRow := "WS-OFF-17,,ws-off-17.corp.example,IT,"
	if !strings.Contains(body, itRow) {
		t.Fatal("the fixture inventory changed: the IT row is gone")
	}
	return e.signedVariant(t, "inventory-ot.csv", strings.Replace(body, itRow, "WS-OFF-17,,ws-off-17.corp.example,OT,", 1))
}

// signedVariant writes an inventory body into the env folder and signs it
// with the custodian key, so a test can change a row and still pass the gate.
func (e respondEnv) signedVariant(t *testing.T, name, body string) string {
	t.Helper()
	path := filepath.Join(e.dir, name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	signInventory(t, e.ob, path)
	return path
}

// planWith runs plan against inventory and writes the plan to out.
func (e respondEnv) planWith(t *testing.T, inventory, out string) plan.Signed {
	t.Helper()
	args := e.args()
	for i, a := range args {
		switch a {
		case "-inventory":
			args[i+1] = inventory
		case "-out":
			args[i+1] = out
		}
	}
	if code, _, stderr := runCLI(args); code != exitAttention {
		t.Fatalf("plan: exit %d, %s", code, stderr)
	}
	return e.readPlan(t, out)
}

func (e respondEnv) readPlan(t *testing.T, path string) plan.Signed {
	t.Helper()
	people, err := approval.LoadPeople(bytes.NewReader(readFile(t, e.people)))
	if err != nil {
		t.Fatal(err)
	}
	s, err := plan.Read(readFile(t, path), people)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func firstNeedingApproval(t *testing.T, s plan.Signed) plan.Item {
	t.Helper()
	for _, it := range s.Body.Items {
		if it.Verdict == "needs-approval" {
			return it
		}
	}
	t.Fatal("the plan has no needs-approval item")
	return plan.Item{}
}

func (e respondEnv) approveArgs(planPath, inventory, key, requestID, out string) []string {
	return []string{"approve", "-plan", planPath, "-key", key, "-people", e.people, "-customer", e.customer,
		"-inventory", inventory, "-request", requestID, "-ticket", "CHG-1042", "-out", out}
}

func (e respondEnv) respondArgs(planPath, token string) []string {
	return []string{"respond", "-plan", planPath, "-approval", token, "-people", e.people, "-customer", e.customer,
		"-inventory", e.inv, "-actionlog", e.actionLog, "-logkey", e.logKey, "-head", headArg(e.actionLog, e.logKey)}
}

// approvedIT makes the IT plan and a token that Sam signs for its first
// needs-approval item.
func (e respondEnv) approvedIT(t *testing.T) (plan.Signed, string) {
	t.Helper()
	s := e.planWith(t, e.inv, e.out)
	token := filepath.Join(e.dir, "token.json")
	mustRun(t, e.approveArgs(e.out, e.inv, e.samKey, firstNeedingApproval(t, s).RequestID, token)...)
	return s, token
}

func logKinds(t *testing.T, path string, key ed25519.PrivateKey) []actionlog.Kind {
	t.Helper()
	f, err := os.Open(path) //nolint:gosec // G304: a path the test builds.
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	}()
	var kinds []actionlog.Kind
	_, err = actionlog.Verify(f, ed25519.PublicKey(key[ed25519.SeedSize:]), actionlog.VerifyOptions{Visit: func(e actionlog.Entry) error {
		kinds = append(kinds, e.Kind)
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	return kinds
}

// The kit's done-test in miniature: the same host once as IT and once as OT.
func TestLab_ApprovedITAndRefusedOT(t *testing.T) {
	e := newRespondEnv(t)
	otInv := e.otInventory(t)
	itPlan := e.planWith(t, e.inv, e.out)
	otOut := filepath.Join(e.dir, "plan-ot.json")
	otPlan := e.planWith(t, otInv, otOut)
	item := firstNeedingApproval(t, itPlan)

	token := filepath.Join(e.dir, "token.json")
	code, stdout, stderr := runCLI(e.approveArgs(e.out, e.inv, e.samKey, item.RequestID, token))
	if code != exitClean {
		t.Fatalf("approve IT: exit %d, %s", code, stderr)
	}
	for _, want := range append([]string{itPlan.Body.PeopleSHA256, itPlan.Body.InventorySHA256, `Customer: "Acme Water" (acme-water)`}, plan.Render(item)...) {
		if !strings.Contains(stdout, want) {
			t.Fatalf("approve output lacks %q:\n%s", want, stdout)
		}
	}

	if len(otPlan.Body.Items) == 0 {
		t.Fatal("the OT plan has no items: the refusal loop would prove nothing")
	}
	for _, it := range otPlan.Body.Items {
		otToken := filepath.Join(e.dir, "ot-token-"+it.RequestID+".json")
		code, _, stderr := runCLI(e.approveArgs(otOut, otInv, e.samKey, it.RequestID, otToken))
		if code != exitError || !strings.Contains(stderr, "plan: item is not class it") {
			t.Fatalf("approve OT item %s: exit %d, stderr %s", it.RequestID, code, stderr)
		}
		if _, err := os.Lstat(otToken); err == nil {
			t.Fatal("a token exists for an OT item")
		}
	}

	code, stdout, stderr = runCLI(e.respondArgs(e.out, token))
	if code != exitClean {
		t.Fatalf("respond: exit %d, %s", code, stderr)
	}
	for _, line := range plan.Render(item) {
		if !strings.Contains(stdout, line) {
			t.Fatalf("respond output lacks %q:\n%s", line, stdout)
		}
	}

	logKey, err := actionlog.LoadKey(e.logKey)
	if err != nil {
		t.Fatal(err)
	}
	got := logKinds(t, e.actionLog, logKey)
	proposals := len(itPlan.Body.Items) + len(otPlan.Body.Items)
	want := []actionlog.Kind{actionlog.KindInit}
	for range proposals {
		want = append(want, actionlog.KindProposal)
	}
	want = append(want, actionlog.KindIntent, actionlog.KindResult)
	if len(got) != len(want) {
		t.Fatalf("log kinds %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("log kinds %v, want %v", got, want)
		}
	}
	// The whole run verifies against the customer, with one init entry.
	_, verifyOut, _ := mustRun(t, e.verifyArgs()...)
	if !strings.HasPrefix(verifyOut, "init 1\nproposal "+strconv.Itoa(proposals)+"\nintent 1\nresult 1\n") {
		t.Fatalf("log verify output %q", verifyOut)
	}
}

func TestApprove_RefusesOwnApproval(t *testing.T) {
	e := newRespondEnv(t)
	s := e.planWith(t, e.inv, e.out)
	token := filepath.Join(e.dir, "token.json")
	code, _, stderr := runCLI(e.approveArgs(e.out, e.inv, e.alexApprover, firstNeedingApproval(t, s).RequestID, token))
	if code != exitError || !strings.Contains(stderr, "same person") {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	if _, err := os.Lstat(token); err == nil {
		t.Fatal("a token was written")
	}
}

func TestApprove_RefusesChangedFiles(t *testing.T) {
	e := newRespondEnv(t)
	s := e.planWith(t, e.inv, e.out)
	id := firstNeedingApproval(t, s).RequestID
	token := filepath.Join(e.dir, "token.json")
	t.Run("inventory", func(t *testing.T) {
		code, _, stderr := runCLI(e.approveArgs(e.out, e.otInventory(t), e.samKey, id, token))
		if code != exitError || !strings.Contains(stderr, "inventory_sha256") {
			t.Fatalf("exit %d, stderr %s", code, stderr)
		}
	})
	t.Run("people", func(t *testing.T) {
		// A second list with one more person, signed by the custodian: the
		// chain is valid, so only the plan's people_sha256 can refuse it.
		changed := filepath.Join(e.dir, "people2.csv")
		if err := os.WriteFile(changed, readFile(t, e.people), 0o600); err != nil {
			t.Fatal(err)
		}
		obRun(t, append([]string{"people", "add", "-people", changed}, e.ob.person(t, "jo.key", "Jo Extra", "approver")...)...)
		obRun(t, "people", "sign", "-people", changed, "-customer", e.customer, "-key", e.ob.path("custodian.key"))
		args := e.approveArgs(e.out, e.inv, e.samKey, id, token)
		for i, a := range args {
			if a == "-people" {
				args[i+1] = changed
			}
		}
		code, _, stderr := runCLI(args)
		if code != exitError || !strings.Contains(stderr, "people_sha256") {
			t.Fatalf("exit %d, stderr %s", code, stderr)
		}
	})
	if _, err := os.Lstat(token); err == nil {
		t.Fatal("a token was written")
	}
}

func TestApprove_RefusesUnknownRequestAndLongWindow(t *testing.T) {
	e := newRespondEnv(t)
	s := e.planWith(t, e.inv, e.out)
	token := filepath.Join(e.dir, "token.json")
	args := e.approveArgs(e.out, e.inv, e.samKey, strings.Repeat("0", 32), token)
	if code, _, _ := runCLI(args); code != exitError {
		t.Fatalf("unknown request: exit %d", code)
	}
	args = e.approveArgs(e.out, e.inv, e.samKey, firstNeedingApproval(t, s).RequestID, token)
	if code, _, _ := runCLI(append(args, "-for", "5h")); code != exitUsage {
		t.Fatalf("5h window: exit %d", code)
	}
	if _, err := os.Lstat(token); err == nil {
		t.Fatal("a token was written")
	}
}

func TestRespond_SecondRunRefused(t *testing.T) {
	e := newRespondEnv(t)
	_, token := e.approvedIT(t)
	if code, _, stderr := runCLI(e.respondArgs(e.out, token)); code != exitClean {
		t.Fatalf("first run: exit %d, %s", code, stderr)
	}
	before := readFile(t, e.actionLog)
	code, _, stderr := runCLI(e.respondArgs(e.out, token))
	if code != exitError || !strings.Contains(stderr, "already has an intent") {
		t.Fatalf("second run: exit %d, %s", code, stderr)
	}
	if !bytes.Equal(before, readFile(t, e.actionLog)) {
		t.Fatal("the second run changed the log")
	}
}

func TestApprove_UsageErrors(t *testing.T) {
	e := newRespondEnv(t)
	s := e.planWith(t, e.inv, e.out)
	token := filepath.Join(e.dir, "token.json")
	base := e.approveArgs(e.out, e.inv, e.samKey, firstNeedingApproval(t, s).RequestID, token)
	for i := 1; i < len(base); i += 2 {
		t.Run("no "+base[i], func(t *testing.T) {
			args := append(append([]string{}, base[:i]...), base[i+2:]...)
			if code, _, _ := runCLI(args); code != exitUsage {
				t.Fatalf("exit %d, want %d", code, exitUsage)
			}
		})
	}
	for name, extra := range map[string][]string{
		"extra argument": {"x"},
		"zero window":    {"-for", "0s"},
		"bad window":     {"-for", "soon"},
	} {
		t.Run(name, func(t *testing.T) {
			if code, _, _ := runCLI(append(append([]string{}, base...), extra...)); code != exitUsage {
				t.Fatalf("exit %d, want %d", code, exitUsage)
			}
		})
	}
	if _, err := os.Lstat(token); err == nil {
		t.Fatal("a usage error wrote a token")
	}
}

func TestRespond_UsageErrors(t *testing.T) {
	e := newRespondEnv(t)
	base := e.respondArgs(e.out, filepath.Join(e.dir, "token.json"))
	for i := 1; i < len(base); i += 2 {
		t.Run("no "+base[i], func(t *testing.T) {
			args := append(append([]string{}, base[:i]...), base[i+2:]...)
			if code, _, _ := runCLI(args); code != exitUsage {
				t.Fatalf("exit %d, want %d", code, exitUsage)
			}
		})
	}
	if code, _, _ := runCLI(append(append([]string{}, base...), "x")); code != exitUsage {
		t.Fatalf("extra argument: exit %d, want %d", code, exitUsage)
	}
}

func (e respondEnv) showArgs(requestID string) []string {
	return []string{"approve", "-show", "-plan", e.out, "-people", e.people, "-customer", e.customer,
		"-inventory", e.inv, "-request", requestID}
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, ent := range ents {
		names = append(names, ent.Name())
	}
	return names
}

// -show lets the approver read the item before any key is chosen.
func TestApprove_ShowPrintsAndWritesNothing(t *testing.T) {
	e := newRespondEnv(t)
	s := e.planWith(t, e.inv, e.out)
	item := firstNeedingApproval(t, s)
	before := dirNames(t, e.dir)
	code, stdout, stderr := runCLI(e.showArgs(item.RequestID))
	if code != exitClean {
		t.Fatalf("exit %d, %s", code, stderr)
	}
	for _, want := range []string{"People list SHA-256:", "Inventory SHA-256:", `Customer: "Acme Water" (acme-water)`, "Request: " + item.RequestID, "approval: required by the triage policy", "concern: ", "evidence observed:"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
	if after := dirNames(t, e.dir); strings.Join(before, ",") != strings.Join(after, ",") {
		t.Fatalf("-show wrote files: before %v, after %v", before, after)
	}
}

func TestApprove_ShowRefusesSigningFlags(t *testing.T) {
	e := newRespondEnv(t)
	s := e.planWith(t, e.inv, e.out)
	id := firstNeedingApproval(t, s).RequestID
	for name, extra := range map[string][]string{
		"key":    {"-key", e.samKey},
		"out":    {"-out", filepath.Join(e.dir, "t.json")},
		"ticket": {"-ticket", "CHG-1"},
		"for":    {"-for", "1h"},
	} {
		t.Run(name, func(t *testing.T) {
			if code, _, _ := runCLI(append(e.showArgs(id), extra...)); code != exitUsage {
				t.Fatalf("exit %d, want %d", code, exitUsage)
			}
		})
	}
}

func TestApprove_ShowStillRefuses(t *testing.T) {
	e := newRespondEnv(t)
	s := e.planWith(t, e.inv, e.out)
	id := firstNeedingApproval(t, s).RequestID
	args := e.showArgs(id)
	for i, a := range args {
		if a == "-inventory" {
			args[i+1] = e.otInventory(t)
		}
	}
	if code, _, stderr := runCLI(args); code != exitError || !strings.Contains(stderr, "inventory_sha256") {
		t.Fatalf("exit %d, %s", code, stderr)
	}
}

// A mismatch must show both values, so the approver can see which file is wrong.
func TestApprove_MismatchPrintsBothHashes(t *testing.T) {
	e := newRespondEnv(t)
	s := e.planWith(t, e.inv, e.out)
	id := firstNeedingApproval(t, s).RequestID
	other := e.otInventory(t)
	code, _, stderr := runCLI(e.approveArgs(e.out, other, e.samKey, id, filepath.Join(e.dir, "token.json")))
	if code != exitError {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{s.Body.InventorySHA256, sha256Hex(readFile(t, other))} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr lacks %s:\n%s", want, stderr)
		}
	}
}

// A collection from a host that does not match its inventory row is
// unverified. approve must refuse every item of such a plan and sign nothing.
func TestApprove_RefusesUnverifiedHost(t *testing.T) {
	e := newRespondEnv(t)
	body := string(readFile(t, fixtureInv))
	const goodID = "9e8d7c6b-5a49-4382-8170-6f5e4d3c2b1a"
	if !strings.Contains(body, goodID) {
		t.Fatal("the fixture inventory changed: the host_id is gone")
	}
	inv := e.signedVariant(t, "inventory-mismatch.csv", strings.Replace(body, goodID, "11111111-2222-4333-8444-555555555555", 1))
	s := e.planWith(t, inv, e.out)
	token := filepath.Join(e.dir, "token.json")
	for _, it := range s.Body.Items {
		if it.Verdict == "needs-approval" {
			t.Fatalf("setup: the host should be unverified, item %s needs approval", it.RequestID)
		}
		code, _, stderr := runCLI(e.approveArgs(e.out, inv, e.samKey, it.RequestID, token))
		if code != exitError {
			t.Fatalf("item %s: exit %d, stderr %s", it.RequestID, code, stderr)
		}
		// Name the refusal, so that another exit 1 fault cannot pass.
		if !strings.Contains(stderr, "refused: plan: item is not class it") {
			t.Fatalf("item %s: stderr does not name the refusal: %s", it.RequestID, stderr)
		}
	}
	if len(s.Body.Items) == 0 {
		t.Fatal("setup: the plan has no items")
	}
	if _, err := os.Lstat(token); err == nil {
		t.Fatal("a token was written")
	}
	// Positive control: the same approve against the plan that the unchanged
	// fixture inventory makes signs. So the refusals above come from the
	// unverified host, and not from the key, the people list or the plan.
	goodPlan := filepath.Join(e.dir, "plan-fixture.json")
	good := e.planWith(t, e.inv, goodPlan)
	code, _, stderr := runCLI(e.approveArgs(goodPlan, e.inv, e.samKey, firstNeedingApproval(t, good).RequestID, token))
	if code != exitClean {
		t.Fatalf("control: exit %d, stderr %s", code, stderr)
	}
}

// tokenWindow returns not_after minus not_before of the token at path, as
// approve signed it. The token is read with the people list and the request
// of the plan item, so that it must verify.
func (e respondEnv) tokenWindow(t *testing.T, s plan.Signed, requestID, path string) time.Duration {
	t.Helper()
	people, err := approval.LoadPeople(bytes.NewReader(readFile(t, e.people)))
	if err != nil {
		t.Fatal(err)
	}
	_, req, err := s.Request(requestID)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := approval.Verify(readFile(t, path), people, req, s.Operator, fixedNow())
	if err != nil {
		t.Fatalf("token at %s does not verify: %v", path, err)
	}
	return tok.NotAfter.Sub(tok.NotBefore)
}

// The window is one hour by default, and 4h is the longest that approve
// accepts. The limit is inclusive: 4h passes and 4h1s is a usage error.
func TestApprove_WindowLimitsAndDefault(t *testing.T) {
	e := newRespondEnv(t)
	s := e.planWith(t, e.inv, e.out)
	id := firstNeedingApproval(t, s).RequestID

	def := filepath.Join(e.dir, "token-default.json")
	if code, _, stderr := runCLI(e.approveArgs(e.out, e.inv, e.samKey, id, def)); code != exitClean {
		t.Fatalf("default window: exit %d, stderr %s", code, stderr)
	}
	if got := e.tokenWindow(t, s, id, def); got != time.Hour {
		t.Fatalf("default window = %s, want 1h0m0s", got)
	}

	limit := filepath.Join(e.dir, "token-4h.json")
	if code, _, stderr := runCLI(append(e.approveArgs(e.out, e.inv, e.samKey, id, limit), "-for", "4h")); code != exitClean {
		t.Fatalf("-for 4h: exit %d, stderr %s", code, stderr)
	}
	if got := e.tokenWindow(t, s, id, limit); got != 4*time.Hour {
		t.Fatalf("-for 4h window = %s, want 4h0m0s", got)
	}

	over := filepath.Join(e.dir, "token-4h1s.json")
	if code, _, _ := runCLI(append(e.approveArgs(e.out, e.inv, e.samKey, id, over), "-for", "4h1s")); code != exitUsage {
		t.Fatalf("-for 4h1s: exit %d, want %d", code, exitUsage)
	}
	if _, err := os.Lstat(over); err == nil {
		t.Fatal("a token was written for -for 4h1s")
	}
}

// A second approve to the same -out must not replace the first token. The
// second run uses another window, so that a replaced file would differ.
func TestApprove_SecondRunRefusesExistingOut(t *testing.T) {
	e := newRespondEnv(t)
	s := e.planWith(t, e.inv, e.out)
	id := firstNeedingApproval(t, s).RequestID
	token := filepath.Join(e.dir, "token.json")
	if code, _, stderr := runCLI(e.approveArgs(e.out, e.inv, e.samKey, id, token)); code != exitClean {
		t.Fatalf("first approve: exit %d, stderr %s", code, stderr)
	}
	first := readFile(t, token)

	code, _, stderr := runCLI(append(e.approveArgs(e.out, e.inv, e.samKey, id, token), "-for", "2h"))
	if code != exitError {
		t.Fatalf("second approve: exit %d, want %d", code, exitError)
	}
	// The error names the existing file, so another exit 1 fault cannot pass.
	if !strings.Contains(stderr, "create file "+strconv.Quote(token)+": file exists") {
		t.Fatalf("second approve: stderr does not name the existing file: %s", stderr)
	}
	if !bytes.Equal(first, readFile(t, token)) {
		t.Fatal("the second approve changed the first token")
	}
}

// approve must leave the action log alone, both when it signs and with -show.
// The log is never a file that approve reads or writes. approve takes no log
// path, so the test watches the log file next to the plan as a stand-in.
func TestApprove_LeavesLogUnchanged(t *testing.T) {
	e := newRespondEnv(t)
	s := e.planWith(t, e.inv, e.out)
	id := firstNeedingApproval(t, s).RequestID
	before := readFile(t, e.actionLog)
	if len(before) == 0 {
		t.Fatal("setup: the action log is empty, so the check proves nothing")
	}

	token := filepath.Join(e.dir, "token.json")
	if code, _, stderr := runCLI(e.approveArgs(e.out, e.inv, e.samKey, id, token)); code != exitClean {
		t.Fatalf("approve: exit %d, stderr %s", code, stderr)
	}
	if !bytes.Equal(before, readFile(t, e.actionLog)) {
		t.Fatal("approve changed the action log")
	}
	if code, _, stderr := runCLI(e.showArgs(id)); code != exitClean {
		t.Fatalf("approve -show: exit %d, stderr %s", code, stderr)
	}
	if !bytes.Equal(before, readFile(t, e.actionLog)) {
		t.Fatal("approve -show changed the action log")
	}
}

// The reason is the first check that matched, which the approver does not
// need. -show must not print it. The control proves the item has a reason to
// omit.
func TestApprove_ShowOmitsReason(t *testing.T) {
	e := newRespondEnv(t)
	s := e.planWith(t, e.inv, e.out)
	item := firstNeedingApproval(t, s)
	if item.Reason == "" {
		t.Fatal("control: the item has no reason, so the check proves nothing")
	}
	code, stdout, stderr := runCLI(e.showArgs(item.RequestID))
	if code != exitClean {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	if strings.Contains(stdout, "reason:") {
		t.Fatalf("-show prints a reason line:\n%s", stdout)
	}
}

// otherCustomer makes a second chain: the same people bytes under a record for
// another customer. The people hash is the same, so only the customer fields
// can tell the two chains apart. It returns the paths of the record, the list
// and a copy of the fixture inventory that the same custodian signed for it.
func (e respondEnv) otherCustomer(t *testing.T) (customer, people, inv string) {
	t.Helper()
	customer = e.ob.path("customer-b.json")
	people = e.ob.path("people-b.csv")
	obRun(t, "customer", "make", "-id", "other-water", "-name", "Other Water", "-custodian-key", e.custodianHex, "-out", customer)
	sig := sshsigtest.Sign(t, e.ob.releasePrv, trust.RecordNamespace, readFile(t, customer))
	if err := os.WriteFile(customer+".sig", sig, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(people, readFile(t, e.people), 0o600); err != nil {
		t.Fatal(err)
	}
	obRun(t, "people", "sign", "-people", people, "-customer", customer, "-key", e.ob.path("custodian.key"))
	inv = e.ob.path("inventory-b.csv")
	if err := os.WriteFile(inv, readFile(t, fixtureInv), 0o600); err != nil {
		t.Fatal(err)
	}
	obRun(t, "inventory", "sign", "-inventory", inv, "-customer", customer, "-key", e.ob.path("custodian.key"))
	return customer, people, inv
}

// withFlag returns args with the value of flag replaced.
func withFlag(t *testing.T, args []string, flag, value string) []string {
	t.Helper()
	out := append([]string{}, args...)
	for i, a := range out {
		if a == flag {
			out[i+1] = value
			return out
		}
	}
	t.Fatalf("no %s in %v", flag, args)
	return nil
}

func TestRespond_RefusesOtherCustomer(t *testing.T) {
	e := newRespondEnv(t)
	_, token := e.approvedIT(t)
	customerB, peopleB, invB := e.otherCustomer(t)
	argsB := withFlag(t, withFlag(t, withFlag(t, e.respondArgs(e.out, token), "-customer", customerB), "-people", peopleB), "-inventory", invB)

	before := readFile(t, e.actionLog)
	code, _, stderr := runCLI(argsB)
	if code != exitError || !strings.Contains(stderr, "customer_id") {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	if !bytes.Equal(before, readFile(t, e.actionLog)) {
		t.Fatal("the refused run changed the log")
	}
	// approve -show and approve refuse the same plan for the other customer.
	if code, _, stderr := runCLI(withFlag(t, withFlag(t, withFlag(t, e.showArgs(firstNeedingApproval(t, e.readPlan(t, e.out)).RequestID), "-customer", customerB), "-people", peopleB), "-inventory", invB)); code != exitError || !strings.Contains(stderr, "customer_id") {
		t.Fatalf("approve -show: exit %d, stderr %s", code, stderr)
	}
	// Positive control: the same files with the right customer run, so the
	// refusal above came from the customer and nothing else.
	if code, _, stderr := runCLI(e.respondArgs(e.out, token)); code != exitClean {
		t.Fatalf("control: exit %d, %s", code, stderr)
	}
}

func TestApprove_RefusesUnsignedPeople(t *testing.T) {
	e := newRespondEnv(t)
	s := e.planWith(t, e.inv, e.out)
	id := firstNeedingApproval(t, s).RequestID
	token := filepath.Join(e.dir, "token.json")
	if err := os.Remove(e.people + ".sig"); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"approve":      e.approveArgs(e.out, e.inv, e.samKey, id, token),
		"approve show": e.showArgs(id),
	} {
		t.Run(name, func(t *testing.T) {
			code, stdout, stderr := runCLI(args)
			if code != exitError || !strings.Contains(stderr, "people list signature") {
				t.Fatalf("exit %d, stderr %s", code, stderr)
			}
			if stdout != "" {
				t.Fatalf("stdout %q", stdout)
			}
		})
	}
	if _, err := os.Lstat(token); err == nil {
		t.Fatal("a token was written")
	}
	// Positive control: with the signature back, the same command signs.
	e2 := newRespondEnv(t)
	s2 := e2.planWith(t, e2.inv, e2.out)
	mustRun(t, e2.approveArgs(e2.out, e2.inv, e2.samKey, firstNeedingApproval(t, s2).RequestID, filepath.Join(e2.dir, "token.json"))...)
}

// failingSink fails every send.
type failingSink struct{}

func (failingSink) Send(context.Context, respond.Action) (respond.Outcome, error) {
	return respond.Outcome{}, errors.New("sink down")
}

func TestRespond_SinkFailurePrintsHead(t *testing.T) {
	e := newRespondEnv(t)
	_, token := e.approvedIT(t)
	old := respondSink
	respondSink = failingSink{}
	t.Cleanup(func() { respondSink = old })
	code, stdout, stderr := runCLI(e.respondArgs(e.out, token))
	if code != exitError || !strings.Contains(stderr, "the sink failed") {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	const warning = "The action may have reached the host: check the host before any retry."
	if !strings.Contains(stdout, warning) {
		t.Errorf("stdout lacks the unknown-delivery warning: %q", stdout)
	}
	_, verifyOut, _ := mustRun(t, e.verifyArgs()...)
	if headOf(t, stdout) != headOf(t, verifyOut) {
		t.Fatalf("respond head %q, verify head %q", headOf(t, stdout), headOf(t, verifyOut))
	}
	// Positive control: the dry-run sink exits 0 and prints a head too.
	respondSink = respond.DryRunSink{}
	e2 := newRespondEnv(t)
	_, token2 := e2.approvedIT(t)
	code, stdout, stderr = runCLI(e2.respondArgs(e2.out, token2))
	if code != exitClean || !headLine.MatchString(stdout) {
		t.Fatalf("control: exit %d, stdout %q, stderr %s", code, stdout, stderr)
	}
	if strings.Contains(stdout, warning) {
		t.Errorf("control: dry run printed the unknown-delivery warning")
	}
}

// TestRespond_PrintsCheckedHashes checks that respond prints the same three
// lines that approve prints, before the first sink line.
func TestRespond_PrintsCheckedHashes(t *testing.T) {
	e := newRespondEnv(t)
	s, token := e.approvedIT(t)
	item := firstNeedingApproval(t, s)

	code, stdout, stderr := runCLI(e.respondArgs(e.out, token))
	if code != exitClean {
		t.Fatalf("respond: exit %d, %s", code, stderr)
	}
	header := "People list SHA-256: " + s.Body.PeopleSHA256 + "\n" +
		"Inventory SHA-256: " + s.Body.InventorySHA256 + "\n" +
		"Request: " + item.RequestID + "\n"
	if !strings.HasPrefix(stdout, header) {
		t.Fatalf("respond output does not start with the checked hashes:\nwant prefix %q\ngot %q", header, stdout)
	}
	first := plan.Render(item)[0]
	if i := strings.Index(stdout, first); i < len(header) {
		t.Fatalf("sink line %q at offset %d comes before the checked hashes", first, i)
	}
}

// The log has changed by the time the delivery state is checked, so the head
// must print even when the state is not valid. A real sink cannot give an
// invalid state, so the test calls finishRespond directly.
func TestFinishRespond_PrintsHeadOnInvalidDelivery(t *testing.T) {
	head := actionlog.Head{Seq: 3, Hash: strings.Repeat("ab", 32)}
	var out bytes.Buffer
	code, err := finishRespond(&out, respond.Outcome{Delivery: "bogus", Head: head})
	if code != exitError || err == nil {
		t.Fatalf("code = %d, err = %v, want exit 1 and an error", code, err)
	}
	if want := "Log head: 3 " + head.Hash + "\n"; !strings.Contains(out.String(), want) {
		t.Errorf("stdout = %q, want it to contain %q", out.String(), want)
	}
	// The error text carries the state with %q, never raw.
	if !strings.Contains(err.Error(), `"bogus"`) {
		t.Errorf("err = %v", err)
	}

	// Positive control: a valid state exits clean and prints the same head.
	out.Reset()
	code, err = finishRespond(&out, respond.Outcome{Delivery: respond.DeliveryNotSent, Head: head})
	if code != exitClean || err != nil || !strings.Contains(out.String(), "Log head: 3 ") {
		t.Errorf("control: code = %d, err = %v, stdout = %q", code, err, out.String())
	}
}

// intentRequestID returns the request ID in the intent entry of a log.
func intentRequestID(t *testing.T, path string, key ed25519.PrivateKey) string {
	t.Helper()
	f, err := os.Open(path) //nolint:gosec // G304: a path the test builds.
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	}()
	var id string
	_, err = actionlog.Verify(f, ed25519.PublicKey(key[ed25519.SeedSize:]), actionlog.VerifyOptions{Visit: func(e actionlog.Entry) error {
		if e.Kind != actionlog.KindIntent {
			return nil
		}
		var p respond.Intent
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			return err
		}
		id = p.RequestID
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// A run that fails at the sink has already written an intent entry. The
// operator needs the checked hashes and the request ID to find that entry.
func TestRespond_SinkFailurePrintsHashes(t *testing.T) {
	e := newRespondEnv(t)
	s, token := e.approvedIT(t)
	old := respondSink
	respondSink = failingSink{}
	t.Cleanup(func() { respondSink = old })

	code, stdout, stderr := runCLI(e.respondArgs(e.out, token))
	if code != exitError || !strings.Contains(stderr, "the sink failed") {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	logKey, err := actionlog.LoadKey(e.logKey)
	if err != nil {
		t.Fatal(err)
	}
	id := intentRequestID(t, e.actionLog, logKey)
	if id == "" || id != firstNeedingApproval(t, s).RequestID {
		t.Fatalf("intent request ID %q, plan item %q", id, firstNeedingApproval(t, s).RequestID)
	}
	header := "People list SHA-256: " + s.Body.PeopleSHA256 + "\n" +
		"Inventory SHA-256: " + s.Body.InventorySHA256 + "\n" +
		"Request: " + id + "\n"
	if !strings.HasPrefix(stdout, header) {
		t.Fatalf("stdout does not start with the checked hashes:\nwant prefix %q\ngot %q", header, stdout)
	}
	if !strings.Contains(stdout, "The action may have reached the host") {
		t.Errorf("stdout lacks the unknown-delivery warning: %q", stdout)
	}
}
