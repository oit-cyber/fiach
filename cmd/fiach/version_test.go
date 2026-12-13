package main

import (
	"runtime/debug"
	"strings"
	"testing"

	"github.com/oit-cyber/fiach/internal/plan"
)

// go test stamps no VCS data, so version() in a test is short. A release
// build stamps a pseudo-version and a 40-byte revision. This test gives
// versionOf that real shape, so a plan made by a release build cannot fail
// its own tool_version check in silence again.
func TestVersionOf_ReleaseBuildFitsThePlan(t *testing.T) {
	rev := strings.Repeat("9e1f253c", 5)
	bi := &debug.BuildInfo{
		Main: debug.Module{Version: "v0.0.0-20261213030454-9e1f253cbd6f"},
		Settings: []debug.BuildSetting{
			{Key: "vcs", Value: "git"},
			{Key: "vcs.revision", Value: rev},
			{Key: "vcs.time", Value: "2026-12-13T03:04:54Z"},
			{Key: "vcs.modified", Value: "true"},
		},
	}
	v := versionOf(bi)
	want := "v0.0.0-20261213030454-9e1f253cbd6f " + rev + " (modified)"
	if v != want {
		t.Fatalf("versionOf = %q, want %q", v, want)
	}
	if len(v) > plan.MaxToolVersion {
		t.Fatalf("a release version is %d bytes, over plan.MaxToolVersion %d", len(v), plan.MaxToolVersion)
	}
	if got := versionOf(nil); got != "unknown" {
		t.Fatalf("versionOf(nil) = %q, want unknown", got)
	}
}
