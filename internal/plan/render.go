package plan

import (
	"fmt"
	"time"

	"github.com/oit-cyber/fiach/internal/policy"
)

// Render returns the lines a person reads for one item. It is a pure
// function of the item. All text is fixed in code. Hostile strings (the
// asset ID, the host key, the file path and the file hash) appear only in
// their %q form.
func Render(it Item) []string {
	switch it.Verdict {
	case policy.NeedsApproval.String():
		// The diff says IT, so it needs a verified IT class.
		if it.AssetClass != ClassIT {
			break
		}
		return renderDiff(it)
	case policy.Refuse.String():
		return renderRefusal(it)
	}
	return []string{fmt.Sprintf("host %q key %q: no action", it.AssetID, it.HostKey)}
}

// The guard lines describe what the host must enforce. This package only
// renders them. The later delivery task must enforce and test each guard on
// the host.
func renderDiff(it Item) []string {
	head := fmt.Sprintf("host %q key %q (IT)", it.AssetID, it.HostKey)
	// The approver must see why the item needs approval, what is wrong with
	// it, and how old the evidence is. These lines come right after the
	// head, in every action. The plan's reason is not shown: under the triage
	// policy it names the first check that matched, which is no fact about
	// the finding.
	why := append([]string{approvalLine}, concernLines(it.Concerns)...)
	seen := "evidence observed: " + it.ObservedAt.UTC().Format(time.RFC3339)
	lead := append([]string{head}, why...)
	lead = append(lead, seen)
	switch it.Action {
	case ActionKill:
		return append(lead,
			"action: kill process",
			fmt.Sprintf("before: process %d started %s is running", it.Target.PID, it.Target.ProcessStart.UTC().Format(time.RFC3339)),
			"after:  that process is stopped; nothing else on the host changes",
			"guard:  the host stops the process only if both the PID and the start time match",
			"never:  no reboot, no other process, no file change",
		)
	case ActionQuarantine:
		return append(lead,
			"action: quarantine file",
			fmt.Sprintf("before: file %q with SHA-256 %q is in place", it.Target.FilePath, it.Target.FileSHA256),
			quarantineAfter(it),
			"guard:  the file hash must match the SHA-256 above at move time",
			"never:  no reboot, no process stop, no other file change",
		)
	case ActionIsolate:
		return append(lead,
			"action: isolate host",
			"before: the host has its normal network traffic",
			"after:  all traffic stops except to the responder's collection channel",
			"never:  no reboot, no process stop, no file change",
		)
	}
	return append(lead, fmt.Sprintf("action: unknown %q; take no action", it.Action))
}

// quarantineAfter renders the destination that the approver signs. Read
// refuses an item with no destination, but Render does not rely on that.
func quarantineAfter(it Item) string {
	dest, ok := QuarantineDest(it.TargetOS, it.Target.FileSHA256)
	if !ok {
		return "after:  the quarantine destination is not known; take no action"
	}
	return fmt.Sprintf("after:  a copy goes into the encrypted collector output; the file moves to %q and the host keeps no copy in place", dest)
}

const approvalLine = "approval: required by the triage policy; Fiach takes no automatic action"

// concernText is the fixed text for each concern. No concern text comes from
// input.
var concernText = map[string]string{
	"critical-asset":            "the asset is marked critical",
	"low-confidence":            "the finding confidence is below the policy minimum",
	"isolate-needs-two-sources": "only one source supports isolation",
	"evidence-in-future":        "the evidence time is after the plan time",
	// The plan does not carry the policy age limit, so the text names it
	// without a number. A number here would be a guess about the policy.
	"stale-evidence": "the evidence is older than the policy age limit",
}

// concernLines renders the concerns. Read refuses an unknown name, but Render
// does not rely on that, so an unknown name shows in its %q form only.
func concernLines(concerns []string) []string {
	if len(concerns) == 0 {
		return []string{"concern: none found"}
	}
	lines := make([]string, 0, len(concerns))
	for _, c := range concerns {
		text, ok := concernText[c]
		if !ok {
			lines = append(lines, fmt.Sprintf("concern: unknown %q", c))
			continue
		}
		lines = append(lines, "concern: "+c+" ("+text+")")
	}
	return lines
}

// pathOmittedNote tells the reader that Build dropped the file path. The
// path is attacker-chosen, so the plan never shows it in part.
const pathOmittedNote = "note: the file path is omitted to fit the plan size limit; the evidence record holds it"

func renderRefusal(it Item) []string {
	lines := refusalLines(it)
	if it.PathOmitted {
		lines = append(lines, pathOmittedNote)
	}
	return lines
}

func refusalLines(it Item) []string {
	head := fmt.Sprintf("host %q key %q: refused (%q)", it.AssetID, it.HostKey, it.Reason)
	switch it.Reason {
	case "ot-or-unknown-asset":
		return append([]string{head}, otRecommendation(it.Action)...)
	case "out-of-scope":
		return []string{head, "The asset is outside the authority scope. Take no action. Report it to the asset owner."}
	case "asset-mismatch":
		return []string{head, "The collection does not match the inventory record. Take no action. Collect again from the correct host."}
	case "target-not-exact":
		return []string{head, "The target is not exact. Take no action. Collect again with the full process or file identity."}
	case ReasonPlanSizeLimit:
		return []string{head, "The file path did not fit in the plan. Take no action. Collect the file again on its own, then make a new plan."}
	case ReasonUnknownOS:
		return []string{head, "The host OS is not known, so the quarantine destination is not known. Take no action. Collect again with a collector that reports the OS."}
	case "stop-switch":
		return []string{head, "The stop switch is on. Take no action until the operator clears it."}
	}
	return []string{head, "Policy refused this item. Take no action. Report it to the operator."}
}

// otRecommendation is the recovery text for an OT or unknown asset, from the
// three points of the spec. The user accepted this text on 2026-12-13. It
// must never tell a person to stop a process or restart an OT asset,
// whatever the action.
func otRecommendation(action string) []string {
	_ = action // the text is the same for every action kind
	return []string{
		"Fiach takes no action on this asset.",
		"1. Isolate at the zone conduit, not on the asset.",
		"2. Decide under site change control, with the asset vendor.",
		"3. Restore to known-good from a verified backup or a signed vendor image, in a planned outage.",
		"Never stop a process on the asset.",
		"Never power-cycle the asset.",
	}
}
