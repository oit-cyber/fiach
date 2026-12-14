package plan

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/oit-cyber/fiach/internal/asset"
	"github.com/oit-cyber/fiach/internal/detect"
	"github.com/oit-cyber/fiach/internal/envelope"
	"github.com/oit-cyber/fiach/internal/policy"
)

// quarantineFinding proposes a quarantine of a short, exact file target.
func quarantineFinding(id, hk string) detect.Finding {
	f := finding(id, hk)
	f.Target = detect.Target{Kind: detect.TargetFile, FilePath: `C:\x\a.exe`, FileSHA256: hex64("c")}
	f.Proposed = detect.ActionQuarantineFile
	return f
}

func TestQuarantineDest(t *testing.T) {
	h := hex64("c")
	for _, c := range []struct {
		name, os, hash, want string
		ok                   bool
	}{
		{"windows", "windows", h, `C:\ProgramData\Fiach\Quarantine\` + h + ".quarantine", true},
		{"linux", "linux", h, "/var/lib/fiach/quarantine/" + h + ".quarantine", true},
		{"capitalised", "Windows", h, "", false},
		{"darwin", "darwin", h, "", false},
		{"empty", "", h, "", false},
		{"padded", " linux", h, "", false},
		{"short hash", "linux", "abcd", "", false},
		{"upper-case hash", "linux", strings.ToUpper(h), "", false},
		{"path in hash", "linux", "../" + h[3:], "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, ok := QuarantineDest(c.os, c.hash)
			if got != c.want || ok != c.ok {
				t.Errorf("QuarantineDest(%q, %q) = %q, %v; want %q, %v", c.os, c.hash, got, ok, c.want, c.ok)
			}
		})
	}
}

func TestBuild_QuarantineGetsTargetOS(t *testing.T) {
	hk := asset.CollectionHostKey(hex64("1"))
	isolate := finding(hex64("c"), hk)
	isolate.Proposed = detect.ActionIsolateHost
	in := testInput(t, itHost(t), quarantineFinding(hex64("a"), hk), finding(hex64("b"), hk), isolate)
	in.HostOS = "linux"
	_, s, err := Build(in, kOp)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Body.Items) != 3 {
		t.Fatalf("items = %d", len(s.Body.Items))
	}
	for _, it := range s.Body.Items {
		want := ""
		if it.Action == ActionQuarantine {
			want = "linux"
		}
		if it.Verdict != policy.NeedsApproval.String() {
			t.Errorf("%s verdict = %s, want needs-approval", it.Action, it.Verdict)
		}
		if it.TargetOS != want {
			t.Errorf("%s TargetOS = %q, want %q", it.Action, it.TargetOS, want)
		}
	}
}

func TestBuild_UnknownOSRefusesQuarantine(t *testing.T) {
	hk := asset.CollectionHostKey(hex64("1"))
	for _, os := range []string{"darwin", "", "Linux"} {
		t.Run(fmt.Sprintf("%q", os), func(t *testing.T) {
			in := testInput(t, itHost(t), quarantineFinding(hex64("a"), hk))
			in.HostOS = os
			raw, s, err := Build(in, kOp)
			if err != nil {
				t.Fatalf("Build: %v", err)
			}
			it := s.Body.Items[0]
			if it.Verdict != policy.Refuse.String() || it.Reason != ReasonUnknownOS || it.TargetOS != "" || it.Concerns != nil {
				t.Errorf("item verdict/reason/os/concerns = %s/%s/%q/%v", it.Verdict, it.Reason, it.TargetOS, it.Concerns)
			}
			if _, err := Read(raw, testPeople(t)); err != nil {
				t.Errorf("Read: %v", err)
			}
			got := joined(Render(it))
			if !strings.Contains(got, "The host OS is not known, so the quarantine destination is not known. Take no action. Collect again with a collector that reports the OS.") {
				t.Errorf("refusal text missing:\n%s", got)
			}
		})
	}
}

func TestRead_TargetOSRules(t *testing.T) {
	people := testPeople(t)
	hk := asset.CollectionHostKey(hex64("1"))
	in := testInput(t, itHost(t), quarantineFinding(hex64("a"), hk), finding(hex64("b"), hk))
	in.HostOS = "windows"
	_, s, err := Build(in, kOp)
	if err != nil {
		t.Fatal(err)
	}
	fresh := func() Body {
		b := s.Body
		b.Items = append([]Item(nil), b.Items...)
		return b
	}
	// Positive control: the unedited body reads, so a refusal below comes from the edit.
	if _, err := Read(sealBody(t, kOp, fresh()), people); err != nil {
		t.Fatalf("control: %v", err)
	}
	// Each case names the rule that must refuse it, so a case cannot pass on
	// another rule.
	cases := map[string]struct {
		edit func(*Body)
		rule string
	}{
		"needs-approval quarantine without target_os": {func(b *Body) { b.Items[0].TargetOS = "" }, "target_os"},
		"quarantine with an unknown target_os":        {func(b *Body) { b.Items[0].TargetOS = "darwin" }, "target_os"},
		"kill item with target_os":                    {func(b *Body) { b.Items[1].TargetOS = "windows" }, "target_os"},
		"refused item with target_os": {func(b *Body) {
			b.Items[0].Verdict, b.Items[0].Reason, b.Items[0].Concerns = policy.Refuse.String(), string(policy.ReasonOutOfScope), nil
		}, "target_os"},
		"unknown-os item needing approval": {func(b *Body) { b.Items[0].Reason = ReasonUnknownOS }, "reason does not match verdict"},
		"unknown-os reason on a kill item": {func(b *Body) {
			b.Items[1].Verdict, b.Items[1].Reason, b.Items[1].Concerns = policy.Refuse.String(), ReasonUnknownOS, nil
		}, "unknown-os"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			b := fresh()
			c.edit(&b)
			_, err := Read(sealBody(t, kOp, b), people)
			if !errors.Is(err, envelope.ErrMalformed) || !strings.Contains(err.Error(), c.rule) {
				t.Fatalf("err = %v, want ErrMalformed naming %q", err, c.rule)
			}
			if strings.Contains(err.Error(), "darwin") {
				t.Errorf("error carries input bytes: %q", err)
			}
		})
	}
}

// The hint tells an operator why a plan from before target_os is refused.
func TestRead_TargetOSRuleHintsAtOldPlans(t *testing.T) {
	hk := asset.CollectionHostKey(hex64("1"))
	in := testInput(t, itHost(t), quarantineFinding(hex64("a"), hk))
	_, s, err := Build(in, kOp)
	if err != nil {
		t.Fatal(err)
	}
	b := s.Body
	b.Items = append([]Item(nil), b.Items...)
	b.Items[0].TargetOS = ""
	_, err = Read(sealBody(t, kOp, b), testPeople(t))
	if err == nil || !strings.Contains(err.Error(), "a plan made before target_os existed must be made again") {
		t.Fatalf("err = %v, want the old-plan hint", err)
	}
}

// The fallback line is the safe text when an item has no destination.
func TestRender_QuarantineWithoutDestinationSaysTakeNoAction(t *testing.T) {
	it := renderItem("quarantine-file")
	it.TargetOS = ""
	if !strings.Contains(joined(Render(it)), "\nafter:  the quarantine destination is not known; take no action\n") {
		t.Errorf("fallback line missing:\n%s", joined(Render(it)))
	}
}

func TestRender_QuarantineNamesDestination(t *testing.T) {
	it := renderItem("quarantine-file")
	for _, c := range []struct{ os, dest string }{
		{"windows", `C:\ProgramData\Fiach\Quarantine\` + strings.Repeat("ab", 32) + ".quarantine"},
		{"linux", "/var/lib/fiach/quarantine/" + strings.Repeat("ab", 32) + ".quarantine"},
	} {
		it.TargetOS = c.os
		want := fmt.Sprintf("after:  a copy goes into the encrypted collector output; the file moves to %q and the host keeps no copy in place", c.dest)
		if !strings.Contains(joined(Render(it)), "\n"+want+"\n") {
			t.Errorf("%s: pinned line missing in:\n%s", c.os, joined(Render(it)))
		}
	}
	// Positive control: the old text is gone.
	if strings.Contains(joined(Render(it)), "the quarantine store") {
		t.Error("old after: line still renders")
	}
}

func TestBuild_SizeLimitDropsTargetOS(t *testing.T) {
	hk := asset.CollectionHostKey(hex64("1"))
	fs := make([]detect.Finding, 11)
	for i := range fs {
		fs[i] = longFile(i+1, hk, detect.ActionQuarantineFile)
	}
	in := testInput(t, itHost(t), fs...)
	in.HostOS = "linux"
	raw, s, err := Build(in, kOp)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	om := omitted(s)
	if len(om) == 0 {
		t.Fatal("no item shed: the test proves nothing")
	}
	for _, it := range om {
		if it.TargetOS != "" || it.Reason != ReasonPlanSizeLimit {
			t.Errorf("shed item TargetOS/reason = %q/%s, want empty/%s", it.TargetOS, it.Reason, ReasonPlanSizeLimit)
		}
	}
	// Positive control: the kept items still name the OS.
	kept := 0
	for _, it := range s.Body.Items {
		if !it.PathOmitted {
			kept++
			if it.TargetOS != "linux" {
				t.Errorf("kept item TargetOS = %q, want linux", it.TargetOS)
			}
		}
	}
	if kept == 0 {
		t.Error("no kept item")
	}
	if _, err := Read(raw, testPeople(t)); err != nil {
		t.Errorf("Read: %v", err)
	}
}
