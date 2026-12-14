package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/oit-cyber/fiach/internal/plan"
)

const registerHeading = "Asset register check (refuse to approve on any difference):"

// The approver checks the target against the customer's asset register, so
// an old signed inventory cannot reach an action. approve prints the check in
// -show mode and before it signs, after the diff the approver reads first.
func TestApprove_PrintsRegisterCheck(t *testing.T) {
	e := newRespondEnv(t)
	s := e.planWith(t, e.inv, e.out)
	item := firstNeedingApproval(t, s)
	block := registerHeading + "\n" +
		`  asset "WS-OFF-17" (fqdn "ws-off-17.corp.example"): class IT, in scope, critical no` + "\n"
	if item.AssetID != "WS-OFF-17" {
		t.Fatalf("the fixture changed: the item's asset is %q", item.AssetID)
	}
	render := plan.Render(item)

	for name, args := range map[string][]string{
		"show": e.showArgs(item.RequestID),
		"sign": e.approveArgs(e.out, e.inv, e.samKey, item.RequestID, filepath.Join(e.dir, "token.json")),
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
		last := strings.Index(stdout, render[len(render)-1])
		if last < 0 || last > at {
			t.Errorf("%s: the register check at %d does not follow the diff's last line at %d", name, at, last)
		}
	}
}

// A refused item gets no register check: the lines would read as
// approvable.
func TestApprove_RefusedPrintsNoRegisterCheck(t *testing.T) {
	e := newRespondEnv(t)
	body := string(readFile(t, fixtureInv))
	const goodID = "9e8d7c6b-5a49-4382-8170-6f5e4d3c2b1a"
	if !strings.Contains(body, goodID) {
		t.Fatal("the fixture inventory changed: the host_id is gone")
	}
	inv := e.signedVariant(t, "inventory-mismatch.csv", strings.Replace(body, goodID, "11111111-2222-4333-8444-555555555555", 1))
	s := e.planWith(t, inv, e.out)
	if len(s.Body.Items) == 0 {
		t.Fatal("setup: the plan has no items")
	}
	token := filepath.Join(e.dir, "token.json")
	for _, it := range s.Body.Items {
		code, stdout, stderr := runCLI(e.approveArgs(e.out, inv, e.samKey, it.RequestID, token))
		if code != exitError || !strings.Contains(stderr, "refused: plan: item is not class it") {
			t.Fatalf("item %s: exit %d, stderr %s", it.RequestID, code, stderr)
		}
		if strings.Contains(stdout, registerHeading) {
			t.Errorf("item %s: a refused item printed the register check:\n%s", it.RequestID, stdout)
		}
	}
	// Positive control: the fixture plan's approvable item prints it, so the
	// absence above comes from the refusal.
	goodPlan := filepath.Join(e.dir, "plan-fixture.json")
	good := e.planWith(t, e.inv, goodPlan)
	code, stdout, stderr := runCLI(e.approveArgs(goodPlan, e.inv, e.samKey, firstNeedingApproval(t, good).RequestID, token))
	if code != exitClean || !strings.Contains(stdout, registerHeading) {
		t.Fatalf("control: exit %d, stderr %s, stdout:\n%s", code, stderr, stdout)
	}
}
