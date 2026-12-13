package cve

import (
	"slices"

	"github.com/oit-cyber/fiach/internal/asset"
)

// controlsOT are the compensating controls that need no patch. The text is
// fixed so that a report reads the same everywhere.
var controlsOT = []string{
	"Restrict the conduit to the declared protocol and port.",
	"Isolate the zone path that the query found.",
	"Turn off the affected service if the asset owner agrees.",
	"Monitor the conduit for traffic to this asset.",
}

const (
	// PatchNoteOT is the first Patch item of an OT or unknown asset. It is
	// Fiach's text, and every later Patch item is CNA text.
	PatchNoteOT  = "A patch on this asset needs the asset owner's change process and outage window."
	itChangeStep = "Patch in the next change window."
)

// Remedy is what a finding suggests. Patch and Workarounds hold the CVE text
// byte-exact. Fiach only suggests: no field here drives an action.
type Remedy struct {
	Patch, FixedIn, Workarounds, Controls []string
	OTFirst                               bool
}

// Remediation builds the suggestion for one match. Every class except
// asset.ClassIT counts as OT, as CLAUDE.md requires: an asset with no
// positive IT tag is OT.
func Remediation(rec Record, m Match, class asset.Class) Remedy {
	r := Remedy{
		FixedIn:     slices.Clone(m.FixedIn),
		Workarounds: slices.Clone(rec.Workarounds),
		OTFirst:     class != asset.ClassIT,
	}
	r.Controls = slices.Clone(controlsOT)
	if r.OTFirst {
		r.Patch = append([]string{PatchNoteOT}, rec.Solutions...)
		return r
	}
	r.Patch = slices.Clone(rec.Solutions)
	r.Controls = append(r.Controls, itChangeStep)
	return r
}
