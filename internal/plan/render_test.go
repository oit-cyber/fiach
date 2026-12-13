package plan

import (
	"fmt"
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
		Action: action, Reason: "policy-needs-approval", ObservedAt: renderStart,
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
	const id = "H\u202e\n"
	want := fmt.Sprintf("%q", id)
	for name, mod := range map[string]func(*Item){
		"diff":    func(*Item) {},
		"refusal": func(it *Item) { it.Verdict, it.Reason = "refuse", "out-of-scope" },
		"unknown": func(it *Item) { it.Action = "nope" },
		"auto":    func(it *Item) { it.Verdict = "auto" },
	} {
		it := renderItem("isolate-host")
		it.AssetID = id
		mod(&it)
		lines := Render(it)
		if !strings.Contains(joined(lines), want) {
			t.Errorf("%s: %s missing in %q", name, want, lines)
		}
		for _, l := range lines {
			if strings.ContainsAny(l, "\u202e\n") {
				t.Errorf("%s: raw hostile byte in %q", name, l)
			}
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

// exemptLine reports a line that starts with "never" or "do not" and holds
// no other clause. A colon, a semicolon, a comma or the word "then", or a
// full stop before the last character, makes it a line with more than one
// clause.
func exemptLine(l string) bool {
	if !strings.HasPrefix(l, "never") && !strings.HasPrefix(l, "do not") {
		return false
	}
	if strings.ContainsAny(l, ":;,") || strings.Contains(l, " then ") {
		return false
	}
	return !strings.Contains(strings.TrimSuffix(l, "."), ".")
}

// violatesOT reports a line that tells a person to stop or restart.
func violatesOT(line string) bool {
	l := strings.ToLower(strings.TrimSpace(line))
	if exemptLine(l) {
		return false
	}
	for _, w := range []string{
		"kill", "stop the", "terminate", "reboot", "restart",
		"power-cycle", "power cycle", "power off", "shut down", "shutdown",
		"reset", "halt",
	} {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

func TestRender_OTNeverSaysStopOrReboot(t *testing.T) {
	for _, bad := range []string{
		"stop the process", "Reboot the PLC", "Kill it", "Terminate it", "Restart it",
		"Power-cycle the asset", "Power cycle the asset", "Power off the asset",
		"Shut down the asset", "Shutdown the asset", "Reset the asset", "Halt the asset",
		"Stop the controller",
		"Never delay: reboot the asset.",
		"Never wait. Reboot the asset.",
		"Do not wait; reboot the asset.",
		"Never wait, reboot the asset",
		"Do not wait, then reboot the asset",
		"Never wait then reboot the asset",
	} {
		if !violatesOT(bad) {
			t.Errorf("positive control: checker must flag %q", bad)
		}
	}
	for _, ok := range []string{"never reboot the asset", "Do not reset the asset."} {
		if violatesOT(ok) {
			t.Errorf("checker must allow %q", ok)
		}
	}
	for _, a := range actions {
		for _, l := range Render(otItem(a)) {
			if violatesOT(l) {
				t.Errorf("%s: forbidden line %q", a, l)
			}
		}
	}
}

func refusalText(reason string) string {
	it := renderItem("kill-process")
	it.Verdict, it.Reason = "refuse", reason
	lines := Render(it)
	return joined(lines[1:]) // the head line holds the reason
}

func TestRender_OtherRefusals(t *testing.T) {
	def := refusalText("something-new")
	for reason, phrase := range map[string]string{
		"out-of-scope":     "authority scope",
		"asset-mismatch":   "inventory record",
		"target-not-exact": "not exact",
		"stop-switch":      "stop switch",
	} {
		got := refusalText(reason)
		if got == def {
			t.Errorf("%s: same text as the default refusal", reason)
		}
		if !strings.Contains(got, phrase) {
			t.Errorf("%s: missing %q in %q", reason, phrase, got)
		}
	}
}

func TestRender_DefaultRefusal(t *testing.T) {
	if got := refusalText("something-new"); !strings.Contains(got, "Policy refused this item") {
		t.Errorf("got %q", got)
	}
}

func TestRender_UnknownAction(t *testing.T) {
	it := renderItem("kill-process")
	it.Action = "evil\u202e"
	got := joined(Render(it))
	if !strings.Contains(got, fmt.Sprintf("%q", it.Action)) || !strings.Contains(got, "take no action") {
		t.Errorf("got %q", got)
	}
}

func TestRender_NonITDiffIsNoAction(t *testing.T) {
	it := renderItem("kill-process")
	it.AssetClass = "ot"
	got := Render(it)
	if len(got) != 1 || !strings.Contains(got[0], "no action") {
		t.Errorf("got %q", got)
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

// The approver must see why the item exists and how old the evidence is.
func TestRender_DiffShowsReasonAndEvidenceTime(t *testing.T) {
	for _, a := range actions {
		it := renderItem(a)
		it.Reason = "odd\u202e reason"
		got := Render(it)
		text := joined(got)
		for _, want := range []string{
			fmt.Sprintf("reason: %q", it.Reason),
			"evidence observed: 2026-12-12T09:02:11Z",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("%s: missing %q in:\n%s", a, want, text)
			}
		}
		if got[0] != `host "WS-OFF-17" (IT)` {
			t.Errorf("%s: head line moved: %q", a, got[0])
		}
		for _, l := range got {
			if strings.ContainsRune(l, '\u202e') {
				t.Errorf("%s: raw U+202E in %q", a, l)
			}
			// IT diffs say "kill" by design. Only the new lines must pass.
			if (strings.HasPrefix(l, "reason:") || strings.HasPrefix(l, "evidence observed:")) && violatesOT(l) {
				t.Errorf("%s: OT checker flags %q", a, l)
			}
		}
	}
}
