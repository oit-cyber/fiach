// Package policy decides what happens to a Finding: automatic containment,
// a request for a person's approval, or refusal.
//
// Decide is pure. The caller passes the window counts and the time, so every
// decision can be replayed from the action log and tested with no clock and
// no store.
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"time"

	"github.com/oit-cyber/fiach/internal/asset"
	"github.com/oit-cyber/fiach/internal/detect"
)

// Verdict is the outcome of Decide. The zero value is Refuse, so a Decision
// that nobody filled in does nothing.
type Verdict int

// Verdicts.
const (
	Refuse Verdict = iota
	NeedsApproval
	Auto
)

func (v Verdict) String() string {
	switch v {
	case NeedsApproval:
		return "needs-approval"
	case Auto:
		return "auto"
	}
	return "refuse"
}

// Reason names the check that decided a verdict.
type Reason string

// Reasons, one per check, in the order the checks run.
const (
	ReasonStopSwitch       Reason = "stop-switch"
	ReasonAssetMismatch    Reason = "asset-mismatch"
	ReasonEvidenceInFuture Reason = "evidence-in-future"
	ReasonOutOfScope       Reason = "out-of-scope"
	ReasonOTOrUnknown      Reason = "ot-or-unknown-asset"
	ReasonTargetNotExact   Reason = "target-not-exact"
	ReasonCriticalAsset    Reason = "critical-asset"
	ReasonLowConfidence    Reason = "low-confidence"
	ReasonSingleSource     Reason = "isolate-needs-two-sources"
	ReasonStaleEvidence    Reason = "stale-evidence"
	ReasonWindowLimit      Reason = "window-limit"
	ReasonAutoNotBuilt     Reason = "auto-not-built"
	ReasonAllChecksPassed  Reason = "all-checks-passed"
)

// Policy is the operator's response policy. Its zero value is the safest
// policy: dry-run, and no action meets a confidence minimum that is not set.
type Policy struct {
	// Stop refuses every action. It is the global stop switch.
	Stop bool
	// Live sends automatic actions. When false (the default) an Auto
	// decision is recorded but not sent: dry-run.
	Live bool
	// MinConfidence is the minimum Finding confidence for an automatic
	// action of each kind. An action with no entry is never automatic.
	MinConfidence map[detect.ActionKind]int
	// MaxEvidenceAge is the oldest evidence an automatic action may rely on.
	MaxEvidenceAge time.Duration
	// WindowLimit is the number of automatic actions allowed in the current
	// window. WindowState says how many already ran.
	WindowLimit int
}

// WindowState is the count of automatic actions already taken in the
// current window. The caller computes it from the action log.
type WindowState struct {
	AutoActions int
}

// Decision is the result of Decide for one Finding.
type Decision struct {
	FindingID    string
	Verdict      Verdict
	Reason       Reason
	Action       detect.ActionKind
	EvidenceHash string
	PolicyHash   string
	// DryRun is true when an Auto verdict must be recorded but not sent.
	DryRun bool
}

// Decide returns the response to f on asset a under policy p.
func Decide(f detect.Finding, a asset.Asset, p Policy, s WindowState, now time.Time) Decision {
	verdict, reason := decideVerdict(f, a, p, s, now)
	return Decision{
		FindingID:    f.ID,
		Verdict:      verdict,
		Reason:       reason,
		Action:       f.Proposed,
		EvidenceHash: f.EvidenceHash,
		PolicyHash:   p.Hash(),
		DryRun:       !p.Live,
	}
}

// decideVerdict runs the checks in order. The first check that matches
// decides; when none matches, the verdict is Auto.
//
// The order is the safety argument, so it is spelled out here:
//
//  1. p.Stop                                  -> Refuse,        ReasonStopSwitch
//     1b. a.HostKey != f.HostKey                 -> Refuse,        ReasonAssetMismatch
//  2. !a.Known || !a.InScope                  -> Refuse,        ReasonOutOfScope
//  3. a.Class != asset.ClassIT                -> Refuse,        ReasonOTOrUnknown
//  4. !exactTarget(f)                         -> Refuse,        ReasonTargetNotExact
//  5. a.Critical                              -> NeedsApproval, ReasonCriticalAsset
//  6. f.Confidence below p's minimum          -> NeedsApproval, ReasonLowConfidence
//  7. isolate with fewer than two sources     -> NeedsApproval, ReasonSingleSource
//     8a. f.ObservedAt after now                 -> NeedsApproval, ReasonEvidenceInFuture
//  8. now - f.ObservedAt > p.MaxEvidenceAge   -> NeedsApproval, ReasonStaleEvidence
//  9. AutoActions < 0 or >= p.WindowLimit     -> NeedsApproval, ReasonWindowLimit
//  10. build without the fiach_auto tag       -> NeedsApproval, ReasonAutoNotBuilt
//  11. otherwise                              -> Auto,          ReasonAllChecksPassed
//
// The Refuse checks come first: a stopped system, an asset record for another
// client, a target outside the customer's authority, an OT or unknown asset,
// or a vague target must never become a request that a tired operator
// approves. A mismatched asset is a lookup defect, so no person may approve an
// action on it. Fiach gives only a recovery recommendation for OT. The build
// check runs last so that a release build still reports which other check
// would have stopped the action.
func decideVerdict(f detect.Finding, a asset.Asset, p Policy, s WindowState, now time.Time) (Verdict, Reason) {
	switch {
	case p.Stop:
		return Refuse, ReasonStopSwitch
	case a.HostKey != f.HostKey:
		return Refuse, ReasonAssetMismatch
	case !a.Known || !a.InScope:
		return Refuse, ReasonOutOfScope
	case a.Class != asset.ClassIT:
		return Refuse, ReasonOTOrUnknown
	case !exactTarget(f):
		return Refuse, ReasonTargetNotExact
	case a.Critical:
		return NeedsApproval, ReasonCriticalAsset
	case !meetsConfidence(f, p):
		return NeedsApproval, ReasonLowConfidence
	case f.Proposed == detect.ActionIsolateHost && sourceCount(f) < 2:
		return NeedsApproval, ReasonSingleSource
	case f.ObservedAt.After(now):
		return NeedsApproval, ReasonEvidenceInFuture
	case now.Sub(f.ObservedAt) > p.MaxEvidenceAge:
		return NeedsApproval, ReasonStaleEvidence
	case s.AutoActions < 0 || s.AutoActions >= p.WindowLimit:
		return NeedsApproval, ReasonWindowLimit
	case !autoBuilt:
		return NeedsApproval, ReasonAutoNotBuilt
	}
	return Auto, ReasonAllChecksPassed
}

// exactTarget reports whether f names one process (PID and start time) or one
// file (path and SHA-256), and proposes an action that fits it: kill needs a
// process, quarantine needs a file, isolate takes either. Any other action is
// never exact.
func exactTarget(f detect.Finding) bool {
	t := f.Target
	process := t.Kind == detect.TargetProcess && t.PID > 0 && !t.ProcessStart.IsZero()
	file := t.Kind == detect.TargetFile && t.FilePath != "" && t.FileSHA256 != ""
	switch f.Proposed {
	case detect.ActionKillProcess:
		return process
	case detect.ActionQuarantineFile:
		return file
	case detect.ActionIsolateHost:
		return process || file
	}
	return false
}

// meetsConfidence reports whether f's confidence reaches p's minimum for its
// action. A minimum below 1 never passes, and a missing entry reads as 0: an
// unrated rule has confidence 0 and must not act alone.
func meetsConfidence(f detect.Finding, p Policy) bool {
	minimum := p.MinConfidence[f.Proposed]
	return minimum >= 1 && f.Confidence >= minimum
}

// sourceCount is the number of distinct sources behind f. A source listed
// twice is still one source.
func sourceCount(f detect.Finding) int {
	return len(slices.Compact(slices.Sorted(slices.Values(f.Sources))))
}

// Hash is a SHA-256 of the policy, recorded in every Decision so the log
// shows which policy made it.
func (p Policy) Hash() string {
	kinds := make([]detect.ActionKind, 0, len(p.MinConfidence))
	for k := range p.MinConfidence {
		kinds = append(kinds, k)
	}
	slices.Sort(kinds)
	b := fmt.Appendf(nil, "fiach/policy/v1\nstop=%t\nlive=%t\nauto=%t\nmaxage=%d\nwindow=%d\n",
		p.Stop, p.Live, autoBuilt, int64(p.MaxEvidenceAge), p.WindowLimit)
	for _, k := range kinds {
		b = fmt.Appendf(b, "min[%d]=%d\n", k, p.MinConfidence[k])
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
