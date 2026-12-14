package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// signedInvCase is one command that leads to an action. prepare returns the
// command line, made while the inventory is still valid.
type signedInvCase struct {
	name    string
	prepare func(t *testing.T, e respondEnv) []string
	// logs is true when the command may write the action log.
	logs bool
}

func signedInvCases() []signedInvCase {
	return []signedInvCase{
		{"plan", func(_ *testing.T, e respondEnv) []string { return e.args() }, true},
		{"approve -show", func(t *testing.T, e respondEnv) []string {
			s := e.planWith(t, e.inv, e.out)
			return e.showArgs(firstNeedingApproval(t, s).RequestID)
		}, false},
		{"respond", func(t *testing.T, e respondEnv) []string {
			_, token := e.approvedIT(t)
			return e.respondArgs(e.out, token)
		}, true},
	}
}

func TestSignedInventory_UnsignedRefused(t *testing.T) {
	for _, c := range signedInvCases() {
		t.Run(c.name, func(t *testing.T) {
			e := newRespondEnv(t)
			args := c.prepare(t, e)
			if err := os.Remove(e.inv + ".sig"); err != nil {
				t.Fatal(err)
			}
			logBefore := readFile(t, e.actionLog)
			code, _, stderr := runCLI(args)
			if code != exitError {
				t.Fatalf("exit %d, stderr %s", code, stderr)
			}
			if !strings.Contains(stderr, "inventory signature") || !strings.Contains(stderr, `"`+e.inv+`.sig"`) {
				t.Errorf("stderr does not name the missing signature: %s", stderr)
			}
			if !bytes.Equal(logBefore, readFile(t, e.actionLog)) {
				t.Error("the refusal changed the action log")
			}
			if c.name == "plan" {
				for _, p := range []string{e.out, e.out + ".tmp"} {
					if _, err := os.Lstat(p); err == nil {
						t.Errorf("a refused plan left %s", filepath.Base(p))
					}
				}
			}
		})
	}
}

// editedRefused edits the target row of the signed inventory after signing and
// expects the refusal, with the action log unchanged.
func editedRefused(t *testing.T, e respondEnv, args []string, from, to string) {
	t.Helper()
	body := string(readFile(t, e.inv))
	edited := strings.Replace(body, from, to, 1)
	if edited == body {
		t.Fatal("setup: the edit changed nothing")
	}
	if err := os.WriteFile(e.inv, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	logBefore := readFile(t, e.actionLog)
	code, _, stderr := runCLI(args)
	if code != exitError || !strings.Contains(stderr, "changed since it was signed") {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	if !bytes.Equal(logBefore, readFile(t, e.actionLog)) {
		t.Error("the refusal changed the action log")
	}
}

const (
	itRow = ",ws-off-17.corp.example,IT,"
	otRow = ",ws-off-17.corp.example,OT,"
)

func TestSignedInventory_OTRowEditedRefused(t *testing.T) {
	for _, c := range signedInvCases() {
		t.Run(c.name+" IT to OT", func(t *testing.T) {
			e := newRespondEnv(t)
			editedRefused(t, e, c.prepare(t, e), itRow, otRow)
		})
	}
	// The attack that matters: an OT row that the operator changes to IT.
	t.Run("plan OT to IT", func(t *testing.T) {
		e := newRespondEnv(t)
		ot := string(readFile(t, e.inv))
		ot = strings.Replace(ot, itRow, otRow, 1)
		if err := os.Remove(e.inv + ".sig"); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(e.inv, []byte(ot), 0o600); err != nil {
			t.Fatal(err)
		}
		signInventory(t, e.ob, e.inv)
		editedRefused(t, e, e.args(), otRow, itRow)
	})
}

// Positive control: the same env and command, with the signed copy, run as
// before. Without it, the refusals above could come from any other fault.
func TestSignedInventory_ValidAccepted(t *testing.T) {
	for _, c := range signedInvCases() {
		t.Run(c.name, func(t *testing.T) {
			e := newRespondEnv(t)
			args := c.prepare(t, e)
			logBefore := readFile(t, e.actionLog)
			code, _, stderr := runCLI(args)
			if code != exitClean && code != exitAttention {
				t.Fatalf("exit %d, stderr %s", code, stderr)
			}
			if strings.Contains(stderr, "signature") || strings.Contains(stderr, "changed since") {
				t.Errorf("stderr: %s", stderr)
			}
			// The control for the "log unchanged" checks: the same comparison
			// reports a change after a valid run, so it can fail.
			if c.logs && bytes.Equal(logBefore, readFile(t, e.actionLog)) {
				t.Error("a valid run did not change the action log, so the unchanged-log checks prove nothing")
			}
		})
	}
}

// An inventory that the custodian signed for another customer is refused
// when the record is customer A's. The valid run is the control.
func TestSignedInventory_OtherCustomerRefused(t *testing.T) {
	for _, c := range signedInvCases() {
		t.Run(c.name, func(t *testing.T) {
			e := newRespondEnv(t)
			args := c.prepare(t, e)
			_, _, invB := e.otherCustomer(t)
			logBefore := readFile(t, e.actionLog)
			code, _, stderr := runCLI(withFlag(t, args, "-inventory", invB))
			if code != exitError || !strings.Contains(stderr, "another customer") {
				t.Fatalf("exit %d, stderr %s", code, stderr)
			}
			if !bytes.Equal(logBefore, readFile(t, e.actionLog)) {
				t.Error("the refusal changed the action log")
			}
			if code, _, stderr := runCLI(args); code != exitClean && code != exitAttention {
				t.Fatalf("control: exit %d, stderr %s", code, stderr)
			}
		})
	}
}
