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
		AssetID: "WS-OFF-17", HostKey: "HK-1", AssetClass: "it", Verdict: "needs-approval",
		Action: action, Reason: "policy-needs-approval", ObservedAt: renderStart,
	}
	switch action {
	case "kill-process":
		it.Target = approval.Target{Kind: "process", PID: 4312, ProcessStart: renderStart}
	case "quarantine-file":
		it.Target = approval.Target{Kind: "file", FilePath: `C:\x\a.exe`, FileSHA256: strings.Repeat("ab", 32)}
		it.TargetOS = OSWindows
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
	quoted := fmt.Sprintf("%q", id)
	for name, c := range map[string]struct {
		mod  func(*Item)
		head string
	}{
		"diff":    {func(*Item) {}, "host " + quoted + ` key "HK-1" (IT)`},
		"refusal": {func(it *Item) { it.Verdict, it.Reason = "refuse", "out-of-scope" }, "host " + quoted + ` key "HK-1": refused ("out-of-scope")`},
		"unknown": {func(it *Item) { it.Action = "nope" }, "host " + quoted + ` key "HK-1" (IT)`},
		"auto":    {func(it *Item) { it.Verdict = "auto" }, "host " + quoted + ` key "HK-1": no action`},
	} {
		it := renderItem("isolate-host")
		it.AssetID = id
		c.mod(&it)
		lines := Render(it)
		if lines[0] != c.head {
			t.Errorf("%s: head line = %q, want %q", name, lines[0], c.head)
		}
		for _, l := range lines {
			if strings.ContainsAny(l, "\u202e\n") {
				t.Errorf("%s: raw hostile byte in %q", name, l)
			}
		}
	}
}

func isBidi(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069)
}

// hostileFields names each item field that Render can print. Each entry
// puts U+202E and U+2067 in one field and reads that field back, so a control
// can prove the scan sees a raw override in that field's position.
var hostileFields = []struct {
	name string
	set  func(*Item, string)
	raw  func(Item) string
}{
	{"AssetID", func(it *Item, h string) { it.AssetID = "H" + h }, func(it Item) string { return it.AssetID }},
	{"HostKey", func(it *Item, h string) { it.HostKey = "K" + h }, func(it Item) string { return it.HostKey }},
	{"FilePath", func(it *Item, h string) { it.Target.FilePath = `C:\x` + h + `.exe` }, func(it Item) string { return it.Target.FilePath }},
	{"FileSHA256", func(it *Item, h string) { it.Target.FileSHA256 = "ab" + h }, func(it Item) string { return it.Target.FileSHA256 }},
	{"Reason", func(it *Item, h string) { it.Reason = "r" + h }, func(it Item) string { return it.Reason }},
	{"Action", func(it *Item, h string) { it.Action = "a" + h }, func(it Item) string { return it.Action }},
	{"Concerns", func(it *Item, h string) { it.Concerns = []string{"c" + h} }, func(it Item) string { return strings.Join(it.Concerns, "") }},
}

// Each hostile field holds U+202E and U+2067. The control scan on the raw
// item proves the scan can see the rune in that field, so a clean output line
// means the rune was escaped or dropped. Each field also runs alone, so one
// printed raw field cannot hide behind the others.
func TestRender_NoRawBidi(t *testing.T) {
	const hostile = "\u202e\u2067"
	for _, a := range actions {
		for _, c := range []struct{ verdict, reason string }{
			{"needs-approval", "critical-asset"},
			{"refuse", "ot-or-unknown-asset"},
			{"refuse", "out-of-scope"},
			{"auto", "all-checks-passed"},
		} {
			for _, only := range append([]string{""}, fieldNames()...) {
				name := a + "/" + c.verdict + "/" + c.reason + "/" + only
				it := renderItem(a)
				it.Verdict, it.Reason = c.verdict, c.reason
				if c.reason == "ot-or-unknown-asset" {
					it.AssetClass = ClassOT
				}
				for _, f := range hostileFields {
					if only != "" && f.name != only {
						continue
					}
					f.set(&it, hostile)
					if strings.IndexFunc(f.raw(it), isBidi) < 0 {
						t.Fatalf("%s: control scan does not find the rune in raw %s", name, f.name)
					}
				}
				for _, l := range Render(it) {
					if strings.IndexFunc(l, isBidi) >= 0 {
						t.Errorf("%s: raw bidi rune in %q", name, l)
					}
				}
			}
		}
	}
}

func fieldNames() []string {
	names := make([]string, len(hostileFields))
	for i, f := range hostileFields {
		names[i] = f.name
	}
	return names
}

// The approver must see the host key the signature binds, in its %q form, on
// every kind of item.
func TestRender_ShowsHostKey(t *testing.T) {
	const key = "K\u202e\"1"
	want := fmt.Sprintf("%q", key)
	for name, mod := range map[string]func(*Item){
		"diff":    func(*Item) {},
		"unknown": func(it *Item) { it.Action = "nope" },
		"refusal": func(it *Item) { it.Verdict, it.Reason = "refuse", "out-of-scope" },
		"ot":      func(it *Item) { it.Verdict, it.Reason, it.AssetClass = "refuse", "ot-or-unknown-asset", ClassOT },
		"auto":    func(it *Item) { it.Verdict = "auto" },
	} {
		it := renderItem("kill-process")
		it.HostKey = key
		mod(&it)
		if text := joined(Render(it)); !strings.Contains(text, "key "+want) {
			t.Errorf("%s: missing key %s in:\n%s", name, want, text)
		}
	}
}

func TestRender_FileSHA256Escaped(t *testing.T) {
	it := renderItem("quarantine-file")
	it.Target.FileSHA256 = "ab\u202ecd"
	text := joined(Render(it))
	if want := fmt.Sprintf("%q", it.Target.FileSHA256); !strings.Contains(text, "SHA-256 "+want) {
		t.Errorf("escaped hash missing:\n%s", text)
	}
	if strings.ContainsRune(text, '\u202e') {
		t.Errorf("raw U+202E in:\n%s", text)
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

const wantApprovalLine = "approval: required by the triage policy; Fiach takes no automatic action"

// The approver must see the approval line, the concerns and how old the
// evidence is. The line that said "reason" is gone: it named a check that
// said nothing about the finding.
func TestRender_DiffShowsApprovalConcernsAndEvidenceTime(t *testing.T) {
	for _, a := range actions {
		it := renderItem(a)
		it.Reason = "odd\u202e reason"
		it.Concerns = []string{"critical-asset", "stale-evidence"}
		got := Render(it)
		text := joined(got)
		for _, want := range []string{
			wantApprovalLine,
			"concern: critical-asset (the asset is marked critical)",
			"concern: stale-evidence (the evidence is older than the policy age limit)",
			"evidence observed: 2026-12-12T09:02:11Z",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("%s: missing %q in:\n%s", a, want, text)
			}
		}
		if strings.Contains(text, "reason:") || strings.Contains(text, "odd") {
			t.Errorf("%s: the reason is still shown:\n%s", a, text)
		}
		if got[0] != `host "WS-OFF-17" key "HK-1" (IT)` || got[1] != wantApprovalLine {
			t.Errorf("%s: head lines moved: %q", a, got[:2])
		}
		for _, l := range got {
			// IT diffs say "kill" by design. Only the new lines must pass.
			if (strings.HasPrefix(l, "approval:") || strings.HasPrefix(l, "concern:") || strings.HasPrefix(l, "evidence observed:")) && violatesOT(l) {
				t.Errorf("%s: OT checker flags %q", a, l)
			}
		}
	}
}

func TestRender_ConcernText(t *testing.T) {
	want := map[string]string{
		"critical-asset":            "the asset is marked critical",
		"low-confidence":            "the finding confidence is below the policy minimum",
		"isolate-needs-two-sources": "only one source supports isolation",
		"evidence-in-future":        "the evidence time is after the plan time",
		"stale-evidence":            "the evidence is older than the policy age limit",
	}
	for reason, text := range want {
		it := renderItem("isolate-host")
		it.Concerns = []string{reason}
		line := "concern: " + reason + " (" + text + ")"
		if !slices.Contains(Render(it), line) {
			t.Errorf("missing %q in %q", line, Render(it))
		}
		if violatesOT(line) {
			t.Errorf("OT checker flags %q", line)
		}
	}
}

func TestRender_NoConcernsSaysNone(t *testing.T) {
	for _, c := range [][]string{nil, {}} {
		it := renderItem("kill-process")
		it.Concerns = c
		if !slices.Contains(Render(it), "concern: none found") {
			t.Errorf("Concerns %#v: missing none line in %q", c, Render(it))
		}
	}
	// Positive control: a real concern removes the none line.
	it := renderItem("kill-process")
	it.Concerns = []string{"critical-asset"}
	if slices.Contains(Render(it), "concern: none found") {
		t.Error("none line shown with a concern")
	}
}

// Render must not trust Read: an unknown concern shows escaped, with no text
// from the input other than its %q form.
func TestRender_UnknownConcernIsEscaped(t *testing.T) {
	it := renderItem("kill-process")
	it.Concerns = []string{"evil\u202e\n"}
	lines := Render(it)
	want := fmt.Sprintf("concern: unknown %q", "evil\u202e\n")
	if !slices.Contains(lines, want) {
		t.Fatalf("missing %q in %q", want, lines)
	}
	for _, l := range lines {
		if strings.ContainsAny(l, "\u202e\n") {
			t.Errorf("raw hostile byte in %q", l)
		}
	}
}
