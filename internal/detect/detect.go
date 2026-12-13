// Package detect turns imported hits into Findings: one per exact target,
// with the evidence behind it and the action it proposes.
//
// It decides nothing about response. Whether a Finding's action runs, waits
// for a person, or is refused is internal/policy's job.
package detect

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/oit-cyber/fiach/internal/evidence"
	"github.com/oit-cyber/fiach/internal/ingest/velociraptor"
)

// Source names an independent source of evidence. Rules from one scan on one
// endpoint are one source: a single attacker who controls the endpoint
// controls all of them.
type Source string

// SourceVelociraptorYARA is a YARA scan run on the endpoint by Velociraptor.
const SourceVelociraptorYARA Source = "velociraptor.yara"

// ActionKind is the containment action a Finding proposes.
type ActionKind int

// Actions. The zero value, ActionNone, proposes nothing.
const (
	ActionNone ActionKind = iota
	ActionKillProcess
	ActionQuarantineFile
	ActionIsolateHost
)

// TargetKind says what a Finding points at.
type TargetKind int

// Target kinds.
const (
	TargetProcess TargetKind = iota + 1
	TargetFile
)

// Target is an exact target: a process with its start time (PIDs are
// reused), or a file with its hash.
type Target struct {
	Kind         TargetKind
	PID          int64
	ProcessStart time.Time // UTC
	FilePath     string
	FileSHA256   string
}

// key identifies the target on one host. The path is length-prefixed; the
// PID and the hash have no separator inside them, and the start time is a
// fixed UTC format, so no two targets share a key. validateHit guarantees a
// known Kind before key is called.
func (t Target) key() string {
	switch t.Kind {
	case TargetProcess:
		return "process\x00" + strconv.FormatInt(t.PID, 10) + "\x00" + t.ProcessStart.UTC().Format(time.RFC3339Nano)
	case TargetFile:
		return "file\x00" + t.FileSHA256 + "\x00" + strconv.Itoa(len(t.FilePath)) + ":" + t.FilePath
	}
	return "unknown"
}

// Finding is one target with the evidence against it.
type Finding struct {
	// ID is a SHA-256 of the client, the target and the EvidenceHash.
	ID string
	// HostKey names the host, as asset.Asset.HostKey does.
	HostKey string
	Target  Target
	// Rules that matched, sorted and unique.
	Rules []string
	// Confidence is the highest confidence of any matched rule, 0 to 100.
	// Several rules on one target do not add up: they share one source.
	Confidence int
	// Sources, sorted and unique.
	Sources []Source
	// Refs, sorted; EvidenceHash is EvidenceHash(Refs).
	Refs         []evidence.Ref
	EvidenceHash string
	// ObservedAt is when the collection ran. Policy uses it for the
	// evidence age limit.
	ObservedAt time.Time
	Proposed   ActionKind
}

// RuleConfidence maps rule names to a confidence from 0 to 100. A rule that
// is not in the table has confidence 0.
type RuleConfidence struct{ m map[string]int }

// NewRuleConfidence checks and copies m.
func NewRuleConfidence(m map[string]int) (RuleConfidence, error) {
	for rule, c := range m {
		if c < 0 || c > 100 {
			return RuleConfidence{}, fmt.Errorf("detect: confidence %d for rule %q outside 0..100", c, rule)
		}
	}
	return RuleConfidence{m: maps.Clone(m)}, nil
}

func (rc RuleConfidence) of(rule string) int { return rc.m[rule] }

// EvidenceHash is the SHA-256 of a set of refs, independent of their order.
// It covers the fields that name evidence bytes (input, collector, offset,
// length, record hash) and leaves out Line and SourceIDs, which are hints for
// people that the input's author can choose.
func EvidenceHash(refs []evidence.Ref) string {
	lines := make([]string, len(refs))
	for i, r := range refs {
		lines[i] = refKey(r)
	}
	slices.Sort(lines)
	h := sha256.New()
	write(h, "fiach/evidence/v1\n", lp(strconv.Itoa(len(lines))))
	for _, l := range lines {
		write(h, l)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// FromYARAHits groups hits by host and exact target into Findings, sorted by
// ID. observedAt is the collection time.
func FromYARAHits(hits []velociraptor.Hit, conf RuleConfidence, observedAt time.Time) ([]Finding, error) {
	type group struct {
		f     Finding
		rules map[string]bool
		refs  map[string]bool // refKey set: a re-imported hit adds nothing
	}
	groups := map[string]*group{}
	for i, h := range hits {
		if err := validateHit(h); err != nil {
			return nil, fmt.Errorf("detect: hit %d: %w", i, err)
		}
		t := targetOf(h.Target)
		k := lp(h.HostKey) + t.key()
		g, ok := groups[k]
		if !ok {
			g = &group{
				refs: map[string]bool{},
				f: Finding{
					HostKey:    h.HostKey,
					Target:     t,
					Sources:    []Source{SourceVelociraptorYARA},
					ObservedAt: observedAt,
					Proposed:   proposedFor(t.Kind),
				},
				rules: map[string]bool{},
			}
			groups[k] = g
		}
		g.rules[h.Rule] = true
		if rk := refKey(h.Ref); !g.refs[rk] {
			g.refs[rk] = true
			g.f.Refs = append(g.f.Refs, h.Ref)
		}
		g.f.Confidence = max(g.f.Confidence, conf.of(h.Rule))
	}

	out := make([]Finding, 0, len(groups))
	for _, g := range groups {
		f := g.f
		f.Rules = slices.Sorted(maps.Keys(g.rules))
		slices.SortFunc(f.Refs, func(a, b evidence.Ref) int { return cmp.Compare(refKey(a), refKey(b)) })
		f.EvidenceHash = EvidenceHash(f.Refs)
		f.ID = findingID(f)
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b Finding) int { return cmp.Compare(a.ID, b.ID) })
	return out, nil
}

// refKey encodes the fields of a ref that name evidence bytes, each with its
// length. It is the identity of a ref for hashing, sorting and dedupe.
func refKey(r evidence.Ref) string {
	return lp(r.InputSHA256) + lp(r.CollectorSHA256) +
		lp(strconv.FormatInt(r.Offset, 10)) + lp(strconv.FormatInt(r.Length, 10)) +
		lp(r.RecordSHA256)
}

// validateHit checks that a hit names an exact target. The parser only emits
// such hits, so a failure here is a code defect, not bad input.
func validateHit(h velociraptor.Hit) error {
	if h.HostKey == "" {
		return errors.New("empty host key")
	}
	t := h.Target
	switch t.Kind {
	case velociraptor.TargetProcess:
		if t.PID <= 0 || t.ProcessStart.IsZero() {
			return errors.New("process target without a PID and a start time")
		}
	case velociraptor.TargetFile:
		if t.FilePath == "" || !evidence.IsSHA256Hex(t.FileSHA256) {
			return errors.New("file target without a path and a SHA-256")
		}
	default:
		return errors.New("unknown target kind")
	}
	return nil
}

func findingID(f Finding) string {
	h := sha256.New()
	write(h, "fiach/finding/v1\n", lp(f.HostKey), lp(f.Target.key()), lp(f.EvidenceHash))
	return hex.EncodeToString(h.Sum(nil))
}

func targetOf(t velociraptor.Target) Target {
	switch t.Kind {
	case velociraptor.TargetProcess:
		return Target{Kind: TargetProcess, PID: t.PID, ProcessStart: t.ProcessStart.UTC()}
	case velociraptor.TargetFile:
		return Target{Kind: TargetFile, FilePath: t.FilePath, FileSHA256: t.FileSHA256}
	}
	return Target{}
}

func proposedFor(k TargetKind) ActionKind {
	switch k {
	case TargetProcess:
		return ActionKillProcess
	case TargetFile:
		return ActionQuarantineFile
	}
	return ActionNone
}

// lp encodes s with its length, so that fields cannot run together.
func lp(s string) string { return strconv.Itoa(len(s)) + ":" + s }

func write(h hash.Hash, parts ...string) {
	for _, p := range parts {
		h.Write([]byte(p)) // hash.Hash.Write never returns an error
	}
}
