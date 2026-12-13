package detect

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oit-cyber/fiach/internal/evidence"
	"github.com/oit-cyber/fiach/internal/ingest/velociraptor"
)

var observed = time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)

func ref(offset int64, record string) evidence.Ref {
	return evidence.Ref{
		InputSHA256:     strings.Repeat("1", 64),
		CollectorSHA256: strings.Repeat("2", 64),
		Offset:          offset,
		Length:          10,
		RecordSHA256:    strings.Repeat(record, 64),
		Line:            offset + 1,
		SourceIDs:       []string{"C.0a1b2c3d4e5f6071"},
	}
}

func procHit(rule string, pid int64, start time.Time, r evidence.Ref) velociraptor.Hit {
	return velociraptor.Hit{
		ClientID: "C.0a1b2c3d4e5f6071",
		HostKey:  "client:C.0a1b2c3d4e5f6071",
		FQDN:     "ws-eng-01.plant.example",
		Rule:     rule,
		Target:   velociraptor.Target{Kind: velociraptor.TargetProcess, PID: pid, ProcessStart: start},
		Ref:      r,
	}
}

func fileHit(rule, path, sha string, r evidence.Ref) velociraptor.Hit {
	return velociraptor.Hit{
		ClientID: "C.0a1b2c3d4e5f6071",
		HostKey:  "client:C.0a1b2c3d4e5f6071",
		FQDN:     "ws-eng-01.plant.example",
		Rule:     rule,
		Target:   velociraptor.Target{Kind: velociraptor.TargetFile, FilePath: path, FileSHA256: sha},
		Ref:      r,
	}
}

func mustConf(t *testing.T, m map[string]int) RuleConfidence {
	t.Helper()
	c, err := NewRuleConfidence(m)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

var start = time.Date(2026, 12, 10, 22, 14, 5, 0, time.UTC)

func mustFind(t *testing.T, hits []velociraptor.Hit, conf RuleConfidence, at time.Time) []Finding {
	t.Helper()
	fs, err := FromYARAHits(hits, conf, at)
	if err != nil {
		t.Fatalf("FromYARAHits: %v", err)
	}
	return fs
}

func TestEvidenceHash_IgnoresOrder(t *testing.T) {
	a, b := ref(0, "a"), ref(100, "b")
	if EvidenceHash([]evidence.Ref{a, b}) != EvidenceHash([]evidence.Ref{b, a}) {
		t.Fatal("hash depends on ref order")
	}
}

// Every field that names evidence bytes changes the hash. The hints do not:
// they are for people, and the input's author controls SourceIDs.
func TestEvidenceHash_CoversEvidenceFieldsOnly(t *testing.T) {
	base := ref(0, "a")
	h0 := EvidenceHash([]evidence.Ref{base})
	changes := map[string]func(r *evidence.Ref){
		"input":     func(r *evidence.Ref) { r.InputSHA256 = strings.Repeat("9", 64) },
		"collector": func(r *evidence.Ref) { r.CollectorSHA256 = strings.Repeat("9", 64) },
		"offset":    func(r *evidence.Ref) { r.Offset = 1 },
		"length":    func(r *evidence.Ref) { r.Length = 11 },
		"record":    func(r *evidence.Ref) { r.RecordSHA256 = strings.Repeat("9", 64) },
	}
	for name, change := range changes {
		r := base
		change(&r)
		if EvidenceHash([]evidence.Ref{r}) == h0 {
			t.Errorf("changing %s does not change the hash", name)
		}
	}
	hint := base
	hint.Line = 99
	hint.SourceIDs = []string{"C.ffffffffffffffff"}
	if EvidenceHash([]evidence.Ref{hint}) != h0 {
		t.Error("a hint field changes the hash")
	}
}

// Field boundaries are encoded, so two different ref lists cannot run
// together into the same bytes.
func TestEvidenceHash_DistinguishesRefSets(t *testing.T) {
	one := EvidenceHash([]evidence.Ref{ref(0, "a")})
	two := EvidenceHash([]evidence.Ref{ref(0, "a"), ref(0, "a")})
	none := EvidenceHash(nil)
	if one == two || one == none || two == none {
		t.Fatal("different ref sets give the same hash")
	}
}

func TestFromYARAHits_GroupsRulesOnOneProcess(t *testing.T) {
	conf := mustConf(t, map[string]int{"Rule_A": 60, "Rule_B": 90})
	hits := []velociraptor.Hit{
		procHit("Rule_A", 4312, start, ref(0, "a")),
		procHit("Rule_B", 4312, start, ref(100, "b")),
	}
	fs := mustFind(t, hits, conf, observed)
	if len(fs) != 1 {
		t.Fatalf("got %d findings, want 1", len(fs))
	}
	f := fs[0]
	if !slices.Equal(f.Rules, []string{"Rule_A", "Rule_B"}) {
		t.Errorf("Rules = %v", f.Rules)
	}
	if f.Confidence != 90 {
		t.Errorf("Confidence = %d, want the higher rule, 90", f.Confidence)
	}
	if len(f.Refs) != 2 || f.EvidenceHash != EvidenceHash(f.Refs) {
		t.Errorf("Refs = %d, EvidenceHash consistent = %v", len(f.Refs), f.EvidenceHash == EvidenceHash(f.Refs))
	}
	if !slices.Equal(f.Sources, []Source{SourceVelociraptorYARA}) {
		t.Errorf("Sources = %v: rules from one endpoint scan are one source", f.Sources)
	}
	if f.Proposed != ActionKillProcess {
		t.Errorf("Proposed = %v, want kill", f.Proposed)
	}
	if f.Target.Kind != TargetProcess || f.Target.PID != 4312 || !f.Target.ProcessStart.Equal(start) {
		t.Errorf("Target = %+v", f.Target)
	}
	if f.HostKey != "client:C.0a1b2c3d4e5f6071" || !f.ObservedAt.Equal(observed) {
		t.Errorf("HostKey=%s ObservedAt=%v", f.HostKey, f.ObservedAt)
	}
}

// A reused PID is a different process: the start time separates them.
func TestFromYARAHits_SamePIDOtherStartIsAnotherFinding(t *testing.T) {
	conf := mustConf(t, map[string]int{"Rule_A": 60})
	hits := []velociraptor.Hit{
		procHit("Rule_A", 4312, start, ref(0, "a")),
		procHit("Rule_A", 4312, start.Add(time.Second), ref(100, "b")),
	}
	fs := mustFind(t, hits, conf, observed)
	if len(fs) != 2 || fs[0].ID == fs[1].ID {
		t.Fatalf("findings = %+v, want two with different IDs", fs)
	}
}

func TestFromYARAHits_FileProposesQuarantine(t *testing.T) {
	conf := mustConf(t, map[string]int{"Rule_F": 70})
	sha := strings.Repeat("c", 64)
	fs := mustFind(t, []velociraptor.Hit{fileHit("Rule_F", `C:\x.exe`, sha, ref(0, "a"))}, conf, observed)
	if len(fs) != 1 {
		t.Fatalf("got %d findings", len(fs))
	}
	f := fs[0]
	if f.Proposed != ActionQuarantineFile || f.Target.Kind != TargetFile || f.Target.FilePath != `C:\x.exe` || f.Target.FileSHA256 != sha {
		t.Errorf("finding = %+v", f)
	}
}

// A rule with no confidence entry gets 0: below any action minimum, so the
// policy asks a person rather than act on an unrated rule.
func TestFromYARAHits_UnknownRuleHasZeroConfidence(t *testing.T) {
	conf := mustConf(t, map[string]int{"Rule_A": 60})
	fs := mustFind(t, []velociraptor.Hit{procHit("Rule_Unrated", 1, start, ref(0, "a"))}, conf, observed)
	if len(fs) != 1 || fs[0].Confidence != 0 {
		t.Fatalf("findings = %+v, want confidence 0", fs)
	}
}

func TestFromYARAHits_DeterministicOrderAndID(t *testing.T) {
	conf := mustConf(t, map[string]int{"R": 50})
	hits := []velociraptor.Hit{
		procHit("R", 30, start, ref(0, "a")),
		procHit("R", 10, start, ref(100, "b")),
		fileHit("R", "/b", strings.Repeat("d", 64), ref(200, "c")),
	}
	first := mustFind(t, hits, conf, observed)
	reversed := slices.Clone(hits)
	slices.Reverse(reversed)
	second := mustFind(t, reversed, conf, observed)
	if len(first) != 3 || len(second) != 3 {
		t.Fatalf("lengths %d, %d", len(first), len(second))
	}
	for i := range first {
		if first[i].ID != second[i].ID {
			t.Fatalf("order depends on input order at %d", i)
		}
		if !evidence.IsSHA256Hex(first[i].ID) {
			t.Errorf("ID %q is not a SHA-256 hex", first[i].ID)
		}
	}
}

func TestNewRuleConfidence_RejectsOutOfRange(t *testing.T) {
	for _, v := range []int{-1, 101} {
		if _, err := NewRuleConfidence(map[string]int{"R": v}); err == nil {
			t.Errorf("accepted confidence %d", v)
		}
	}
	if _, err := NewRuleConfidence(map[string]int{"R": 0, "S": 100}); err != nil {
		t.Errorf("control: %v", err)
	}
}

// A hit that is not exact can only come from a code defect (the parser never
// emits one), so it fails the call rather than become a vague Finding.
func TestFromYARAHits_RejectsHitsThatAreNotExact(t *testing.T) {
	conf := mustConf(t, map[string]int{"R": 100})
	sha := strings.Repeat("c", 64)
	cases := map[string]velociraptor.Hit{
		"unknown kind":      func() velociraptor.Hit { h := procHit("R", 1, start, ref(0, "a")); h.Target.Kind = 0; return h }(),
		"zero start time":   procHit("R", 1, time.Time{}, ref(0, "a")),
		"zero pid":          procHit("R", 0, start, ref(0, "a")),
		"empty file hash":   fileHit("R", "/x", "", ref(0, "a")),
		"file hash not hex": fileHit("R", "/x", strings.Repeat("Z", 64), ref(0, "a")),
		"empty file path":   fileHit("R", "", sha, ref(0, "a")),
		"empty host key":    func() velociraptor.Hit { h := procHit("R", 1, start, ref(0, "a")); h.HostKey = ""; return h }(),
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := FromYARAHits([]velociraptor.Hit{h}, conf, observed); err == nil {
				t.Error("FromYARAHits accepted the hit")
			}
		})
	}
	// Positive control: the unchanged templates are accepted.
	mustFind(t, []velociraptor.Hit{procHit("R", 1, start, ref(0, "a")), fileHit("R", "/x", sha, ref(1, "b"))}, conf, observed)
}

// Without length prefixes, offset 1 + length 23 and offset 12 + length 3
// encode to the same digits.
func TestEvidenceHash_FieldBoundariesAreEncoded(t *testing.T) {
	a, b := ref(1, "a"), ref(12, "a")
	a.Length, b.Length = 23, 3
	if EvidenceHash([]evidence.Ref{a}) == EvidenceHash([]evidence.Ref{b}) {
		t.Fatal("moving digits between offset and length keeps the hash")
	}
}

// Importing the same hit twice must not change the Finding.
func TestFromYARAHits_DuplicateHitKeepsSameFinding(t *testing.T) {
	conf := mustConf(t, map[string]int{"R": 50})
	h := procHit("R", 7, start, ref(0, "a"))
	once := mustFind(t, []velociraptor.Hit{h}, conf, observed)
	twice := mustFind(t, []velociraptor.Hit{h, h}, conf, observed)
	if len(twice) != 1 || twice[0].ID != once[0].ID || len(twice[0].Refs) != 1 {
		t.Fatalf("twice = %+v, want the same single Finding", twice)
	}
}

func TestFromYARAHits_TargetIdentity(t *testing.T) {
	conf := mustConf(t, map[string]int{"R": 50})
	sha := strings.Repeat("c", 64)
	aest := time.FixedZone("AEST", 10*3600)

	other := procHit("R", 7, start, ref(100, "b"))
	other.HostKey = "client:C.1111111111111111"

	cases := []struct {
		name string
		hits []velociraptor.Hit
		want int
	}{
		{"same instant, other zone", []velociraptor.Hit{procHit("R", 7, start, ref(0, "a")), procHit("R", 7, start.In(aest), ref(100, "b"))}, 1},
		{"same process, other client", []velociraptor.Hit{procHit("R", 7, start, ref(0, "a")), other}, 2},
		{"same hash, other path", []velociraptor.Hit{fileHit("R", "/a", sha, ref(0, "a")), fileHit("R", "/b", sha, ref(100, "b"))}, 2},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := len(mustFind(t, c.hits, conf, observed)); got != c.want {
				t.Fatalf("findings = %d, want %d", got, c.want)
			}
		})
	}
}
