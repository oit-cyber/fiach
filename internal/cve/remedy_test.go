package cve

import (
	"slices"
	"testing"

	"github.com/oit-cyber/fiach/internal/asset"
)

var otControls = []string{
	"Restrict the conduit to the declared protocol and port.",
	"Isolate the zone path that the query found.",
	"Turn off the affected service if the asset owner agrees.",
	"Monitor the conduit for traffic to this asset.",
}

const otNote = "A patch on this asset needs the asset owner's change process and outage window."

func TestRemediation_OTListsControlsFirst(t *testing.T) {
	r := Record{ID: "CVE-2099-0001", Solutions: []string{"Update to 1.4.0."}}
	got := Remediation(r, Match{FixedIn: []string{"1.4.0"}}, asset.ClassOT)
	if !got.OTFirst || !slices.Equal(got.Controls, otControls) {
		t.Fatalf("got %+v", got)
	}
	if !slices.Equal(got.Patch, []string{otNote, "Update to 1.4.0."}) {
		t.Fatalf("Patch %q", got.Patch)
	}
	if !slices.Equal(got.FixedIn, []string{"1.4.0"}) {
		t.Fatalf("FixedIn %q", got.FixedIn)
	}
}

func TestRemediation_UnknownClassIsOT(t *testing.T) {
	if got := Remediation(Record{}, Match{}, asset.Class(99)); !got.OTFirst {
		t.Fatal("unknown class must count as OT")
	}
}

func TestRemediation_ITAddsChangeWindow(t *testing.T) {
	r := Record{ID: "CVE-2099-0001", Solutions: []string{"Update to 1.4.0."}}
	got := Remediation(r, Match{}, asset.ClassIT)
	want := append(slices.Clone(otControls), "Patch in the next change window.")
	if got.OTFirst || !slices.Equal(got.Controls, want) {
		t.Fatalf("got %+v", got)
	}
	if !slices.Equal(got.Patch, []string{"Update to 1.4.0."}) {
		t.Fatalf("Patch %q", got.Patch)
	}
}

func TestRemediation_KeepsCVEText(t *testing.T) {
	sol := []string{"  Update\u202e to <1.4.0>\n", ""}
	wk := []string{"Block port 502\x00 \"now\""}
	r := Record{Solutions: sol, Workarounds: wk}
	got := Remediation(r, Match{}, asset.ClassIT)
	if !slices.Equal(got.Patch, sol) || !slices.Equal(got.Workarounds, wk) {
		t.Fatalf("text changed: %q %q", got.Patch, got.Workarounds)
	}
	// The result must not alias the record, so a caller edit cannot change it.
	got.Patch[0] = "x"
	if r.Solutions[0] == "x" {
		t.Fatal("Patch aliases the record")
	}
}

func TestRemediation_NoRecordTextStillHasControls(t *testing.T) {
	got := Remediation(Record{}, Match{}, asset.ClassOT)
	if len(got.Controls) != 4 || len(got.Patch) != 1 {
		t.Fatalf("got %+v", got)
	}
}
