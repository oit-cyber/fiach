package main

import (
	"strings"
	"testing"
)

// dropFlag returns args without flag and its value. Without the flag, args
// are returned as they are.
func dropFlag(args []string, flag string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		if args[i] == flag && i+1 < len(args) {
			i++
			continue
		}
		out = append(out, args[i])
	}
	return out
}

// A head that no log holds: seq 99 with a hash of nines.
var absentHead = "99:" + strings.Repeat("9", 64)

// plan and respond take the head from the change ticket. Without it they
// refuse, before any read of the log.
func TestPlanAndRespond_RequireHead(t *testing.T) {
	e := newRespondEnv(t)
	if code, _, stderr := runCLI(dropFlag(e.args(), "-head")); code != exitUsage || !strings.Contains(stderr, "-head") {
		t.Errorf("plan without -head: exit %d, stderr %q", code, stderr)
	}
	_, token := e.approvedIT(t)
	if code, _, stderr := runCLI(dropFlag(e.respondArgs(e.out, token), "-head")); code != exitUsage || !strings.Contains(stderr, "-head") {
		t.Errorf("respond without -head: exit %d, stderr %q", code, stderr)
	}
}

// A head that the log does not hold means the log was cut or replaced
// since the ticket was written, so plan and respond refuse it.
func TestPlanAndRespond_RefuseHeadNotInLog(t *testing.T) {
	e := newRespondEnv(t)
	planArgs := append(dropFlag(e.args(), "-head"), "-head", absentHead)
	if code, _, stderr := runCLI(planArgs); code != exitError || !strings.Contains(stderr, "checkpoint") {
		t.Errorf("plan: exit %d, stderr %q, want exit 1 naming the checkpoint", code, stderr)
	}
	_, token := e.approvedIT(t)
	respondArgs := append(dropFlag(e.respondArgs(e.out, token), "-head"), "-head", absentHead)
	if code, _, stderr := runCLI(respondArgs); code != exitError || !strings.Contains(stderr, "checkpoint") {
		t.Errorf("respond: exit %d, stderr %q, want exit 1 naming the checkpoint", code, stderr)
	}
}

// After log init the ticket holds seq 1. A wrong hash at seq 1 is the most
// likely mistake, and the error must name the checkpoint, not an empty log.
func TestPlan_WrongHashAtSeqOneNamesCheckpoint(t *testing.T) {
	e := newPlanEnv(t)
	args := append(dropFlag(e.args(), "-head"), "-head", "1:"+strings.Repeat("9", 64))
	code, _, stderr := runCLI(args)
	if code != exitError || !strings.Contains(stderr, "checkpoint") || strings.Contains(stderr, "no entry") {
		t.Errorf("exit %d, stderr %q, want exit 1 naming the checkpoint", code, stderr)
	}
}
