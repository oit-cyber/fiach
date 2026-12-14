package plan

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/oit-cyber/fiach/internal/approval"
	"github.com/oit-cyber/fiach/internal/asset"
	"github.com/oit-cyber/fiach/internal/detect"
	"github.com/oit-cyber/fiach/internal/envelope"
	"github.com/oit-cyber/fiach/internal/policy"
)

// longFile is a finding with the longest real path. With proposed set to
// quarantine it needs approval on an IT host. With kill-process it is
// refused (target-not-exact) but keeps the path as a record.
func longFile(i int, hk string, proposed detect.ActionKind) detect.Finding {
	f := finding(fmt.Sprintf("%064x", i), hk)
	f.Target = detect.Target{Kind: detect.TargetFile, FilePath: strings.Repeat("a", MaxFilePathBytes), FileSHA256: hex64("c")}
	f.Proposed = proposed
	return f
}

func omitted(s Signed) []Item {
	var out []Item
	for _, it := range s.Body.Items {
		if it.PathOmitted {
			out = append(out, it)
		}
	}
	return out
}

// Issue #11, item 1: an attacker who plants many long paths on one host must
// not stop the kill item of that host.
func TestBuild_LongPathsDoNotStopTheKillItem(t *testing.T) {
	hk := asset.CollectionHostKey(hex64("1"))
	fs := []detect.Finding{finding(fmt.Sprintf("%064x", 100), hk)} // kill, exact process
	for i := 1; i <= 11; i++ {
		fs = append(fs, longFile(i, hk, detect.ActionQuarantineFile))
	}
	raw, s, err := Build(testInput(t, itHost(t), fs...), kOp)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(raw) > MaxPlanBytes {
		t.Fatalf("plan is %d bytes, over MaxPlanBytes", len(raw))
	}
	kill := s.Body.Items[len(s.Body.Items)-1] // the largest finding ID sorts last
	if kill.Action != ActionKill || kill.Verdict != policy.NeedsApproval.String() || kill.PathOmitted {
		t.Errorf("kill item = %+v, want an untouched needs-approval kill", kill)
	}
	om := omitted(s)
	if len(om) != 1 {
		t.Fatalf("%d paths omitted, want 1 (ten long paths fit)", len(om))
	}
	it := om[0]
	if it.Verdict != policy.Refuse.String() || it.Reason != ReasonPlanSizeLimit || it.Concerns != nil {
		t.Errorf("omitted item verdict/reason/concerns = %s/%s/%v, want refuse/%s/nil", it.Verdict, it.Reason, it.Concerns, ReasonPlanSizeLimit)
	}
	if it.Target.FilePath != "" || it.Target.FileSHA256 != hex64("c") || it.EvidenceHash != hex64("e") {
		t.Errorf("omitted target = %+v, evidence %q: want no path, the hash and the evidence kept", it.Target, it.EvidenceHash)
	}
	// The other quarantine items keep the path byte-exact and still need approval.
	for _, it := range s.Body.Items {
		if it.Action != ActionQuarantine || it.PathOmitted {
			continue
		}
		if len(it.Target.FilePath) != MaxFilePathBytes || it.Verdict != policy.NeedsApproval.String() {
			t.Errorf("kept item %s: path %d bytes, verdict %s", it.FindingID, len(it.Target.FilePath), it.Verdict)
		}
	}
}

// A refused item keeps its own reason when it loses the path, so an OT item
// keeps its recovery text.
func TestBuild_RefusedItemKeepsReasonWhenPathOmitted(t *testing.T) {
	hk := asset.CollectionHostKey(hex64("1"))
	fs := make([]detect.Finding, 11)
	for i := range fs {
		fs[i] = longFile(i+1, hk, detect.ActionQuarantineFile)
	}
	_, s, err := Build(testInput(t, otHost(t), fs...), kOp)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	om := omitted(s)
	if len(om) != 1 {
		t.Fatalf("%d paths omitted, want 1", len(om))
	}
	if om[0].Reason != string(policy.ReasonOTOrUnknown) || om[0].AssetClass != ClassOT {
		t.Errorf("omitted OT item reason/class = %s/%s, want %s/ot", om[0].Reason, om[0].AssetClass, policy.ReasonOTOrUnknown)
	}
}

// Control for the tests above: a plan that fits loses no path.
func TestBuild_FittingPlanOmitsNoPath(t *testing.T) {
	hk := asset.CollectionHostKey(hex64("1"))
	fs := make([]detect.Finding, 10)
	for i := range fs {
		fs[i] = longFile(i+1, hk, detect.ActionQuarantineFile)
	}
	_, s, err := Build(testInput(t, itHost(t), fs...), kOp)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if n := len(omitted(s)); n != 0 {
		t.Errorf("%d paths omitted, want 0", n)
	}
}

// pathOmittedBody is a body whose item 0 lost its path under the size rule.
func pathOmittedBody(t testing.TB) Body {
	t.Helper()
	b := reasonItem(t, policy.Refuse, ReasonPlanSizeLimit)
	b.Items[0].Action = ActionQuarantine
	b.Items[0].Target = approval.Target{Kind: "file", FileSHA256: hex64("c")}
	b.Items[0].PathOmitted = true
	return b
}

func TestRead_PathOmittedRules(t *testing.T) {
	people := testPeople(t)
	if _, err := Read(sealBody(t, kOp, pathOmittedBody(t)), people); err != nil {
		t.Fatalf("control: %v", err)
	}
	cases := []struct {
		name string
		edit func(*Item)
		rule string
	}{
		{"path_omitted but a path is present", func(it *Item) { it.Target.FilePath = "C:\\x" }, "path_omitted item has a file_path"},
		{"path_omitted on a process target", func(it *Item) {
			it.Action = ActionKill
			it.Target = approval.Target{Kind: "process", PID: 7, ProcessStart: now}
		}, "path_omitted needs a file target"},
		{"plan-size-limit without path_omitted", func(it *Item) { it.PathOmitted = false }, "plan-size-limit needs path_omitted"},
		{"plan-size-limit on needs-approval", func(it *Item) { it.Verdict = policy.NeedsApproval.String() }, "reason does not match verdict"},
	}
	for _, c := range cases {
		b := pathOmittedBody(t)
		c.edit(&b.Items[0])
		_, err := Read(sealBody(t, kOp, b), people)
		if !errors.Is(err, envelope.ErrMalformed) || !strings.Contains(err.Error(), c.rule) {
			t.Errorf("%s: err = %v, want ErrMalformed with %q", c.name, err, c.rule)
		}
	}
}

func TestRender_PathOmitted(t *testing.T) {
	const note = "note: the file path is omitted to fit the plan size limit; the evidence record holds it"
	it := pathOmittedBody(t).Items[0]
	lines := Render(it)
	if !strings.Contains(lines[0], `refused ("plan-size-limit")`) {
		t.Errorf("head = %q", lines[0])
	}
	if !strings.Contains(strings.Join(lines, "\n"), "Collect the file again") {
		t.Errorf("no recovery line: %q", lines)
	}
	if !slices.Contains(lines, note) {
		t.Errorf("no note line: %q", lines)
	}
	// An OT item that lost its path keeps the OT text and gets the note.
	ot := it
	ot.AssetClass, ot.Reason = ClassOT, string(policy.ReasonOTOrUnknown)
	otLines := Render(ot)
	if !slices.Contains(otLines, note) || !slices.Contains(otLines, "Never power-cycle the asset.") {
		t.Errorf("OT lines = %q", otLines)
	}
	// Control: the same OT item with its path has no note.
	ot.PathOmitted, ot.Target.FilePath = false, "C:\\x"
	if slices.Contains(Render(ot), note) {
		t.Errorf("note shows on an item that kept its path")
	}
}

// On a refused item, a one-byte path costs fewer bytes than the
// path_omitted marker that replaces it, so Build keeps that path.
func TestBuild_KeepsPathShorterThanMarker(t *testing.T) {
	hk := asset.CollectionHostKey(hex64("1"))
	short := longFile(1, hk, detect.ActionKillProcess) // refused: target-not-exact
	short.Target.FilePath = "a"
	fs := []detect.Finding{short}
	for i := 2; i <= 12; i++ {
		fs = append(fs, longFile(i, hk, detect.ActionKillProcess))
	}
	_, s, err := Build(testInput(t, itHost(t), fs...), kOp)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if first := s.Body.Items[0]; first.PathOmitted || first.Target.FilePath != "a" {
		t.Errorf("the one-byte path was omitted: %+v", first.Target)
	}
	if n := len(omitted(s)); n != 1 {
		t.Errorf("%d paths omitted, want 1", n)
	}
}

// fileFinding is longFile with a path of n bytes.
func fileFinding(i int, hk string, proposed detect.ActionKind, n int) detect.Finding {
	f := longFile(i, hk, proposed)
	f.Target.FilePath = strings.Repeat("a", n)
	return f
}

func omittedIDs(s Signed) map[string]bool {
	ids := map[string]bool{}
	for _, it := range omitted(s) {
		ids[it.FindingID] = true
	}
	return ids
}

// shedFirst: refused items lose their paths before any item that needs
// approval, even when their paths are shorter and their finding IDs sort
// later. Inside the refused group the longest path goes first. The fixture
// is about 12 KB over the limit, so one refused path is enough.
func TestBuild_RefusedPathsGoFirst(t *testing.T) {
	hk := asset.CollectionHostKey(hex64("1"))
	var fs []detect.Finding
	for i := 1; i <= 10; i++ {
		fs = append(fs, fileFinding(i, hk, detect.ActionQuarantineFile, MaxFilePathBytes-i))
	}
	fs = append(fs,
		fileFinding(20, hk, detect.ActionKillProcess, 30000), // refused: target-not-exact
		fileFinding(21, hk, detect.ActionKillProcess, 40000),
	)
	_, s, err := Build(testInput(t, itHost(t), fs...), kOp)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	got := omittedIDs(s)
	if len(got) != 1 || !got[fmt.Sprintf("%064x", 21)] {
		t.Errorf("omitted = %v, want only refused item 21 (the longer refused path)", got)
	}
}

// shedFirst: inside one verdict group the longest path goes first, so the
// fewest paths are lost.
func TestBuild_LongestPathGoesFirst(t *testing.T) {
	hk := asset.CollectionHostKey(hex64("1"))
	fs := []detect.Finding{fileFinding(1, hk, detect.ActionQuarantineFile, 50000)}
	for i := 2; i <= 12; i++ {
		fs = append(fs, fileFinding(i, hk, detect.ActionQuarantineFile, MaxFilePathBytes))
	}
	_, s, err := Build(testInput(t, itHost(t), fs...), kOp)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	got := omittedIDs(s)
	if got[fmt.Sprintf("%064x", 1)] || len(got) != 1 {
		t.Errorf("omitted = %v, want one long path and not finding 1", got)
	}
}

// A process target carries no path in the plan, even when the finding has
// one. detect never sets it, but Build is a public API: with the path, eleven
// such findings broke the plan.
func TestBuild_ProcessTargetDropsPath(t *testing.T) {
	hk := asset.CollectionHostKey(hex64("1"))
	fs := make([]detect.Finding, 11)
	for i := range fs {
		f := finding(fmt.Sprintf("%064x", i+1), hk) // kill, exact process
		f.Target.FilePath = strings.Repeat("a", MaxFilePathBytes)
		fs[i] = f
	}
	_, s, err := Build(testInput(t, itHost(t), fs...), kOp)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	for _, it := range s.Body.Items {
		if it.Target.FilePath != "" || it.PathOmitted || it.Verdict != policy.NeedsApproval.String() {
			t.Errorf("item %s: path %d bytes, omitted %v, verdict %s", it.FindingID, len(it.Target.FilePath), it.PathOmitted, it.Verdict)
		}
	}
}
