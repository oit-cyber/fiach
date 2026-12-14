package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/oit-cyber/fiach/internal/plan"
)

// Issue #11, item 3: the token binds the plan, policy and evidence hashes,
// so the approver sees all three, in -show mode and before a signature. The
// approver can match the evidence hash to the finding in the report (same
// label), and the plan hash to the one that fiach plan printed for the
// operator, who gives it by another route.
func TestApprove_PrintsBoundHashes(t *testing.T) {
	e := newRespondEnv(t)
	s := e.planWith(t, fixtureInv, e.out)
	item := firstNeedingApproval(t, s)
	block := `Customer: "Acme Water" (acme-water)` + "\n" +
		"Plan hash: " + s.Hash + "\n" +
		"Policy hash: " + s.Body.PolicyHash + "\n" +
		"Evidence SHA-256: " + item.EvidenceHash + "\n"

	for name, args := range map[string][]string{
		"show": e.showArgs(item.RequestID),
		"sign": e.approveArgs(e.out, fixtureInv, e.samKey, item.RequestID, filepath.Join(e.dir, "token.json")),
	} {
		code, stdout, stderr := runCLI(args)
		if code != exitClean {
			t.Fatalf("%s: exit %d, %s", name, code, stderr)
		}
		at := strings.Index(stdout, block)
		if at < 0 {
			t.Errorf("%s: stdout lacks the block\n%s\ngot:\n%s", name, block, stdout)
			continue
		}
		// The approver reads the hashes before the diff.
		if diff := strings.Index(stdout, plan.Render(item)[0]); diff < at+len(block) {
			t.Errorf("%s: the diff starts at %d, before the end of the hashes at %d", name, diff, at+len(block))
		}
	}
}

// fiach plan prints the plan and policy hashes, so the operator has the
// values that the approver compares.
func TestPlan_PrintsPlanAndPolicyHashes(t *testing.T) {
	e := newRespondEnv(t)
	code, stdout, stderr := runCLI(e.args())
	if code != exitAttention {
		t.Fatalf("plan: exit %d, %s", code, stderr)
	}
	s := e.readPlan(t, e.out)
	want := "items)\nPlan hash: " + s.Hash + "\nPolicy hash: " + s.Body.PolicyHash + "\n"
	if !strings.Contains(stdout, want) {
		t.Errorf("stdout lacks %q after the Plan line:\n%s", want, stdout)
	}
}
