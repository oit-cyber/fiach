package main

import (
	"testing"

	"github.com/oit-cyber/fiach/internal/ingest/velociraptor"
	"github.com/oit-cyber/fiach/internal/plan"
)

// A path the importer accepts must also pass the plan reader, or a Windows
// long path would import and then fail at the plan step. The two packages
// cannot import each other, so this top package holds the check.
func TestLimits_PathAgreesWithPlan(t *testing.T) {
	if velociraptor.MaxPathLen != plan.MaxFilePathBytes {
		t.Fatalf("velociraptor.MaxPathLen = %d, plan.MaxFilePathBytes = %d",
			velociraptor.MaxPathLen, plan.MaxFilePathBytes)
	}
}
