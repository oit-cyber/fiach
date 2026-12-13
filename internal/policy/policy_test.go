package policy

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oit-cyber/fiach/internal/asset"
	"github.com/oit-cyber/fiach/internal/detect"
)

var now = time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

// Base inputs pass every check, so each row changes only what it names.
func baseFinding() detect.Finding {
	return detect.Finding{
		ID:           strings.Repeat("f", 64),
		HostKey:      "client:C.aabbccddeeff0011",
		Target:       detect.Target{Kind: detect.TargetProcess, PID: 4312, ProcessStart: now.Add(-time.Hour)},
		Rules:        []string{"R"},
		Confidence:   90,
		Sources:      []detect.Source{detect.SourceVelociraptorYARA},
		EvidenceHash: strings.Repeat("e", 64),
		ObservedAt:   now.Add(-10 * time.Minute),
		Proposed:     detect.ActionKillProcess,
	}
}

func baseAsset() asset.Asset {
	return asset.Asset{HostKey: "client:C.aabbccddeeff0011", ID: "WS-OFF-17", ClientID: "C.aabbccddeeff0011", Class: asset.ClassIT, InScope: true, Known: true}
}

func basePolicy() Policy {
	return Policy{
		Live: true,
		MinConfidence: map[detect.ActionKind]int{
			detect.ActionKillProcess:    80,
			detect.ActionQuarantineFile: 70,
			detect.ActionIsolateHost:    95,
		},
		MaxEvidenceAge: 30 * time.Minute,
		WindowLimit:    5,
	}
}

type row struct {
	name   string
	f      func(*detect.Finding)
	a      func(*asset.Asset)
	p      func(*Policy)
	s      WindowState
	want   Verdict
	reason Reason
}

func TestDecide(t *testing.T) {
	isolate := func(f *detect.Finding) { f.Proposed = detect.ActionIsolateHost; f.Confidence = 99 }
	rows := []row{
		// One row per check, in order.
		{name: "1 stop switch", p: func(p *Policy) { p.Stop = true }, want: Refuse, reason: ReasonStopSwitch},
		{name: "2 out of scope", a: func(a *asset.Asset) { a.InScope = false }, want: Refuse, reason: ReasonOutOfScope},
		{name: "2 unknown asset", a: func(a *asset.Asset) { a.Known = false }, want: Refuse, reason: ReasonOutOfScope},
		{name: "2 zero asset", a: func(a *asset.Asset) { *a = asset.Asset{HostKey: a.HostKey} }, want: Refuse, reason: ReasonOutOfScope},
		{name: "1b asset for another host", a: func(a *asset.Asset) { a.HostKey = "client:C.1111111111111111" }, want: Refuse, reason: ReasonAssetMismatch},
		{name: "3 kill on a file", f: func(f *detect.Finding) {
			f.Target = detect.Target{Kind: detect.TargetFile, FilePath: "/x", FileSHA256: strings.Repeat("c", 64)}
		}, want: Refuse, reason: ReasonTargetNotExact},
		{name: "3 quarantine on a process", f: func(f *detect.Finding) { f.Proposed = detect.ActionQuarantineFile }, want: Refuse, reason: ReasonTargetNotExact},
		{name: "3 unknown action", f: func(f *detect.Finding) { f.Proposed = 99 }, p: func(p *Policy) { p.MinConfidence[99] = 1 }, want: Refuse, reason: ReasonTargetNotExact},
		{name: "3 unknown class value", a: func(a *asset.Asset) { a.Class = 7 }, want: Refuse, reason: ReasonOTOrUnknown},
		{name: "6 minimum below 1 never passes", f: func(f *detect.Finding) { f.Confidence = 0 }, p: func(p *Policy) { p.MinConfidence[detect.ActionKillProcess] = 0 }, want: NeedsApproval, reason: ReasonLowConfidence},
		{name: "6 negative minimum never passes", p: func(p *Policy) { p.MinConfidence[detect.ActionKillProcess] = -5 }, want: NeedsApproval, reason: ReasonLowConfidence},
		{name: "7 isolate, one source listed twice", f: func(f *detect.Finding) { isolate(f); f.Sources = append(f.Sources, f.Sources[0]) }, want: NeedsApproval, reason: ReasonSingleSource},
		{name: "8 evidence from the future", f: func(f *detect.Finding) { f.ObservedAt = now.Add(time.Second) }, want: NeedsApproval, reason: ReasonEvidenceInFuture},
		{name: "9 negative window count", s: WindowState{AutoActions: -1}, want: NeedsApproval, reason: ReasonWindowLimit},
		{name: "3 no start time", f: func(f *detect.Finding) { f.Target.ProcessStart = time.Time{} }, want: Refuse, reason: ReasonTargetNotExact},
		{name: "3 no file hash", f: func(f *detect.Finding) {
			f.Target = detect.Target{Kind: detect.TargetFile, FilePath: "/x"}
			f.Proposed = detect.ActionQuarantineFile
		}, want: Refuse, reason: ReasonTargetNotExact},
		{name: "3 no action", f: func(f *detect.Finding) { f.Proposed = detect.ActionNone }, want: Refuse, reason: ReasonTargetNotExact},
		{name: "3 OT asset", a: func(a *asset.Asset) { a.Class = asset.ClassOT }, want: Refuse, reason: ReasonOTOrUnknown},
		{name: "3 OT beats vague target", a: func(a *asset.Asset) { a.Class = asset.ClassOT },
			f: func(f *detect.Finding) { f.Target.PID = 0 }, want: Refuse, reason: ReasonOTOrUnknown},
		{name: "5 critical IT asset", a: func(a *asset.Asset) { a.Critical = true }, want: NeedsApproval, reason: ReasonCriticalAsset},
		{name: "6 low confidence", f: func(f *detect.Finding) { f.Confidence = 79 }, want: NeedsApproval, reason: ReasonLowConfidence},
		{name: "6 no minimum for action", p: func(p *Policy) { delete(p.MinConfidence, detect.ActionKillProcess) }, want: NeedsApproval, reason: ReasonLowConfidence},
		{name: "7 isolate, one source", f: isolate, want: NeedsApproval, reason: ReasonSingleSource},
		{name: "8 stale evidence", f: func(f *detect.Finding) { f.ObservedAt = now.Add(-31 * time.Minute) }, want: NeedsApproval, reason: ReasonStaleEvidence},
		{name: "9 window full", s: WindowState{AutoActions: 6}, want: NeedsApproval, reason: ReasonWindowLimit},
		{name: "10 all checks pass", want: autoWant(), reason: autoReason()},

		// Order: when two checks match, the earlier one decides.
		{name: "order: stop beats OT", p: func(p *Policy) { p.Stop = true }, a: func(a *asset.Asset) { a.Class = asset.ClassOT }, want: Refuse, reason: ReasonStopSwitch},
		{name: "order: stop beats asset mismatch", p: func(p *Policy) { p.Stop = true }, a: func(a *asset.Asset) { a.HostKey = "client:C.1111111111111111" }, want: Refuse, reason: ReasonStopSwitch},
		{name: "order: asset mismatch beats out of scope", a: func(a *asset.Asset) { a.HostKey = "client:C.1111111111111111"; a.InScope = false }, want: Refuse, reason: ReasonAssetMismatch},
		{name: "order: stop beats out of scope", p: func(p *Policy) { p.Stop = true }, a: func(a *asset.Asset) { a.InScope = false }, want: Refuse, reason: ReasonStopSwitch},
		{name: "order: scope beats vague target", a: func(a *asset.Asset) { a.InScope = false }, f: func(f *detect.Finding) { f.Target.PID = 0 }, want: Refuse, reason: ReasonOutOfScope},
		{name: "order: scope beats OT", a: func(a *asset.Asset) { a.Class = asset.ClassOT; a.InScope = false }, want: Refuse, reason: ReasonOutOfScope},
		{name: "order: OT beats critical", a: func(a *asset.Asset) { a.Class = asset.ClassOT; a.Critical = true }, want: Refuse, reason: ReasonOTOrUnknown},
		{name: "order: critical beats low confidence", a: func(a *asset.Asset) { a.Critical = true }, f: func(f *detect.Finding) { f.Confidence = 1 }, want: NeedsApproval, reason: ReasonCriticalAsset},
		{name: "order: low confidence beats one source", f: func(f *detect.Finding) { isolate(f); f.Confidence = 94 }, want: NeedsApproval, reason: ReasonLowConfidence},
		{name: "order: one source beats stale", f: func(f *detect.Finding) { isolate(f); f.ObservedAt = now.Add(-time.Hour) }, want: NeedsApproval, reason: ReasonSingleSource},
		{name: "order: one source beats future evidence", f: func(f *detect.Finding) { isolate(f); f.ObservedAt = now.Add(time.Minute) }, want: NeedsApproval, reason: ReasonSingleSource},
		{name: "order: future beats stale (negative max age)", f: func(f *detect.Finding) { f.ObservedAt = now.Add(time.Second) }, p: func(p *Policy) { p.MaxEvidenceAge = -time.Hour }, want: NeedsApproval, reason: ReasonEvidenceInFuture},
		{name: "order: stale beats window", f: func(f *detect.Finding) { f.ObservedAt = now.Add(-time.Hour) }, s: WindowState{AutoActions: 99}, want: NeedsApproval, reason: ReasonStaleEvidence},

		// Boundaries.
		{name: "boundary: confidence at minimum passes", f: func(f *detect.Finding) { f.Confidence = 80 }, want: autoWant(), reason: autoReason()},
		{name: "boundary: evidence observed now passes", f: func(f *detect.Finding) { f.ObservedAt = now }, want: autoWant(), reason: autoReason()},
		{name: "boundary: isolate of a file target passes", f: func(f *detect.Finding) {
			isolate(f)
			f.Target = detect.Target{Kind: detect.TargetFile, FilePath: "/x", FileSHA256: strings.Repeat("c", 64)}
			f.Sources = append(f.Sources, "zeek.conn")
		}, want: autoWant(), reason: autoReason()},
		{name: "boundary: evidence exactly max age passes", f: func(f *detect.Finding) { f.ObservedAt = now.Add(-30 * time.Minute) }, want: autoWant(), reason: autoReason()},
		{name: "boundary: one below window limit passes", s: WindowState{AutoActions: 4}, want: autoWant(), reason: autoReason()},
		{name: "boundary: window count at limit stops", s: WindowState{AutoActions: 5}, want: NeedsApproval, reason: ReasonWindowLimit},
		{name: "boundary: isolate with two sources passes", f: func(f *detect.Finding) {
			isolate(f)
			f.Sources = append(f.Sources, "zeek.conn")
		}, want: autoWant(), reason: autoReason()},
	}

	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			f, a, p := baseFinding(), baseAsset(), basePolicy()
			if r.f != nil {
				r.f(&f)
			}
			if r.a != nil {
				r.a(&a)
			}
			if r.p != nil {
				r.p(&p)
			}
			d := Decide(f, a, p, r.s, now)
			if d.Verdict != r.want || d.Reason != r.reason {
				t.Fatalf("Decide = %v/%s, want %v/%s", d.Verdict, d.Reason, r.want, r.reason)
			}
			// Every row also checks the table, so VerdictFor cannot drift from Decide.
			if v, ok := VerdictFor(d.Reason); !ok || v != d.Verdict {
				t.Fatalf("VerdictFor(%s) = %v/%v, want %v/true", d.Reason, v, ok, d.Verdict)
			}
		})
	}
}

func TestVerdictFor_Unknown(t *testing.T) {
	for _, r := range []Reason{"", "no-such-reason", "ALL-CHECKS-PASSED", "stop-switch "} {
		if v, ok := VerdictFor(r); ok {
			t.Errorf("VerdictFor(%q) = %v/true, want false", r, v)
		}
	}
}

func TestDecide_ZeroPolicyIsDryRunAndNeverAuto(t *testing.T) {
	d := Decide(baseFinding(), baseAsset(), Policy{}, WindowState{}, now)
	if d.Verdict == Auto || !d.DryRun {
		t.Fatalf("zero policy gave %+v", d)
	}
}

func TestDecide_CarriesFindingAndPolicy(t *testing.T) {
	f, p := baseFinding(), basePolicy()
	d := Decide(f, baseAsset(), p, WindowState{}, now)
	if d.FindingID != f.ID || d.EvidenceHash != f.EvidenceHash || d.Action != f.Proposed || d.PolicyHash != p.Hash() || d.DryRun {
		t.Fatalf("decision = %+v", d)
	}
}

func TestZeroDecisionRefuses(t *testing.T) {
	if (Decision{}).Verdict != Refuse {
		t.Fatal("zero Decision does not refuse")
	}
}

func TestPolicyHash_ChangesWithEveryField(t *testing.T) {
	base := basePolicy().Hash()
	changes := map[string]func(*Policy){
		"stop":    func(p *Policy) { p.Stop = true },
		"live":    func(p *Policy) { p.Live = false },
		"age":     func(p *Policy) { p.MaxEvidenceAge++ },
		"window":  func(p *Policy) { p.WindowLimit++ },
		"minimum": func(p *Policy) { p.MinConfidence[detect.ActionKillProcess]++ },
		"entry":   func(p *Policy) { delete(p.MinConfidence, detect.ActionIsolateHost) },
	}
	for name, change := range changes {
		p := basePolicy()
		change(&p)
		if p.Hash() == base {
			t.Errorf("changing %s keeps the policy hash", name)
		}
	}
}

func TestConcerns(t *testing.T) {
	isolate := func(f *detect.Finding) { f.Proposed = detect.ActionIsolateHost; f.Confidence = 99 }
	future := func(f *detect.Finding) { f.ObservedAt = now.Add(time.Minute) }
	stale := func(f *detect.Finding) { f.ObservedAt = now.Add(-time.Hour) }
	cases := []struct {
		name string
		f    func(*detect.Finding)
		a    func(*asset.Asset)
		p    func(*Policy)
		want []Reason
	}{
		{name: "clean finding", want: nil},
		{name: "critical asset", a: func(a *asset.Asset) { a.Critical = true }, want: []Reason{ReasonCriticalAsset}},
		{name: "low confidence", f: func(f *detect.Finding) { f.Confidence = 79 }, want: []Reason{ReasonLowConfidence}},
		{name: "confidence with a minimum, at minimum", f: func(f *detect.Finding) { f.Confidence = 80 }, want: nil},
		{name: "confidence with no entry is not a concern", f: func(f *detect.Finding) { f.Confidence = 0 },
			p: func(p *Policy) { delete(p.MinConfidence, detect.ActionKillProcess) }, want: nil},
		{name: "confidence with a nil map is not a concern", f: func(f *detect.Finding) { f.Confidence = 0 },
			p: func(p *Policy) { p.MinConfidence = nil }, want: nil},
		{name: "confidence with a minimum below 1 is not a concern", f: func(f *detect.Finding) { f.Confidence = 0 },
			p: func(p *Policy) { p.MinConfidence[detect.ActionKillProcess] = 0 }, want: nil},
		{name: "single source", f: isolate, p: func(p *Policy) { p.MinConfidence[detect.ActionIsolateHost] = 95 }, want: []Reason{ReasonSingleSource}},
		{name: "evidence in the future", f: future, want: []Reason{ReasonEvidenceInFuture}},
		{name: "stale evidence", f: stale, want: []Reason{ReasonStaleEvidence}},
		// A negative max age makes future evidence also stale, so all five match.
		{name: "all five, in check order",
			a:    func(a *asset.Asset) { a.Critical = true },
			f:    func(f *detect.Finding) { isolate(f); f.Confidence = 1; future(f) },
			p:    func(p *Policy) { p.MaxEvidenceAge = -time.Hour },
			want: []Reason{ReasonCriticalAsset, ReasonLowConfidence, ReasonSingleSource, ReasonEvidenceInFuture, ReasonStaleEvidence}},
		{name: "critical, low confidence, single source and stale",
			a:    func(a *asset.Asset) { a.Critical = true },
			f:    func(f *detect.Finding) { isolate(f); f.Confidence = 1; stale(f) },
			want: []Reason{ReasonCriticalAsset, ReasonLowConfidence, ReasonSingleSource, ReasonStaleEvidence}},
		{name: "no window, build or refuse reason",
			a: func(a *asset.Asset) { a.Class = asset.ClassOT; a.InScope = false },
			p: func(p *Policy) { p.Stop = true; p.WindowLimit = 0 }, want: nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f, a, p := baseFinding(), baseAsset(), basePolicy()
			if c.f != nil {
				c.f(&f)
			}
			if c.a != nil {
				c.a(&a)
			}
			if c.p != nil {
				c.p(&p)
			}
			got := Concerns(f, a, p, now)
			if !slices.Equal(got, c.want) {
				t.Fatalf("Concerns = %v, want %v", got, c.want)
			}
			if c.want == nil && got != nil {
				t.Fatalf("Concerns = %#v, want nil", got)
			}
		})
	}
}

// The triage policy has no minimum, so confidence 0 is no concern, while
// Decide still reports low-confidence for it. The two answer different questions.
func TestConcerns_TriagePolicyHasNoConfidenceConcern(t *testing.T) {
	f, a := baseFinding(), baseAsset()
	f.Confidence = 0
	p := Policy{MaxEvidenceAge: 24 * time.Hour}
	if got := Concerns(f, a, p, now); got != nil {
		t.Fatalf("Concerns = %v, want nil", got)
	}
	if d := Decide(f, a, p, WindowState{}, now); d.Reason != ReasonLowConfidence {
		t.Fatalf("Decide reason = %s, want low-confidence", d.Reason)
	}
}
