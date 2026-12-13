package plan

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oit-cyber/fiach/internal/approval"
)

var renderStart = time.Date(2026, 12, 12, 9, 2, 11, 0, time.UTC)

func renderItem(action string) Item {
	it := Item{
		AssetID: "WS-OFF-17", AssetClass: "it", Verdict: "needs-approval",
		Action: action,
	}
	switch action {
	case "kill-process":
		it.Target = approval.Target{Kind: "process", PID: 4312, ProcessStart: renderStart}
	case "quarantine-file":
		it.Target = approval.Target{Kind: "file", FilePath: `C:\x\a.exe`, FileSHA256: strings.Repeat("ab", 32)}
	}
	return it
}

func joined(lines []string) string { return strings.Join(lines, "\n") }

func TestRender_KillDiff(t *testing.T) {
	got := joined(Render(renderItem("kill-process")))
	for _, want := range []string{
		"action: kill process",
		"4312",
		"2026-12-12T09:02:11Z",
		"only if both the PID and the start time match",
		"never:  no reboot",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
}

func TestRender_QuarantineEscapesPath(t *testing.T) {
	it := renderItem("quarantine-file")
	it.Target.FilePath = "C:\\x\u202etxt.exe"
	lines := Render(it)
	if !strings.Contains(joined(lines), `"C:\\x\u202etxt.exe"`) {
		t.Errorf("escaped path missing:\n%s", joined(lines))
	}
	for _, l := range lines {
		if strings.ContainsRune(l, '\u202e') {
			t.Errorf("raw U+202E in line %q", l)
		}
	}
}

func TestRender_EscapesAssetID(t *testing.T) {
	it := renderItem("isolate-host")
	it.AssetID = "H\u202e\n"
	for _, l := range Render(it) {
		if strings.ContainsAny(l, "\u202e") || strings.Count(l, "\n") > 0 {
			t.Errorf("raw hostile byte in line %q", l)
		}
	}
}

var actions = []string{"kill-process", "quarantine-file", "isolate-host"}

func otItem(action string) Item {
	it := renderItem(action)
	it.AssetClass = "ot"
	it.Verdict = "refuse"
	it.Reason = "ot-or-unknown-asset"
	return it
}

func TestRender_OTRecommendation(t *testing.T) {
	for _, a := range actions {
		got := strings.ToLower(joined(Render(otItem(a))))
		for _, want := range []string{"zone conduit", "site change control", "known-good"} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: missing %q in:\n%s", a, want, got)
			}
		}
	}
}

// violatesOT reports a line that tells a person to stop or restart.
func violatesOT(line string) bool {
	l := strings.ToLower(strings.TrimSpace(line))
	if strings.HasPrefix(l, "never") || strings.HasPrefix(l, "do not") {
		return false
	}
	for _, w := range []string{"kill", "stop the process", "terminate", "reboot", "restart"} {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

func TestRender_OTNeverSaysStopOrReboot(t *testing.T) {
	if !violatesOT("stop the process") || !violatesOT("Reboot the PLC") {
		t.Fatal("positive control: checker must flag a stop or reboot line")
	}
	if violatesOT("never reboot the asset") {
		t.Fatal("checker must allow a never line")
	}
	for _, a := range actions {
		for _, l := range Render(otItem(a)) {
			if violatesOT(l) {
				t.Errorf("%s: forbidden line %q", a, l)
			}
		}
	}
}

func TestRender_OtherRefusals(t *testing.T) {
	for _, r := range []string{"out-of-scope", "asset-mismatch", "target-not-exact", "stop-switch"} {
		it := renderItem("kill-process")
		it.Verdict, it.Reason = "refuse", r
		if len(Render(it)) == 0 {
			t.Errorf("%s: no text", r)
		}
		for _, l := range Render(it) {
			if l == "" {
				t.Errorf("%s: empty line", r)
			}
		}
	}
}

func TestRender_QuarantineAndIsolateDiff(t *testing.T) {
	q := joined(Render(renderItem("quarantine-file")))
	for _, want := range []string{strings.Repeat("ab", 32), "hash must match"} {
		if !strings.Contains(q, want) {
			t.Errorf("quarantine missing %q:\n%s", want, q)
		}
	}
	if iso := joined(Render(renderItem("isolate-host"))); !slices.ContainsFunc([]string{iso}, func(s string) bool { return strings.Contains(s, "collection channel") }) {
		t.Errorf("isolate missing channel:\n%s", iso)
	}
}

func TestRender_AutoSaysNoAction(t *testing.T) {
	it := renderItem("kill-process")
	it.Verdict = "auto"
	if got := Render(it); len(got) != 1 || !strings.Contains(got[0], "no action") {
		t.Errorf("got %q", got)
	}
}
