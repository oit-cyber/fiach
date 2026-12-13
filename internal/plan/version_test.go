package plan

import (
	"strings"
	"testing"
)

// A release build stamps the VCS data, so its version is a pseudo-version, a
// 40-byte revision and a modified mark. go test stamps none of that, which is
// why every other test passes with a short version.
const vcsToolVersion = "v0.0.0-20261213030454-9e1f253cbd6f " +
	"9e1f253cbd6f0123456789abcdef0123456789ab (modified)"

func TestBuild_AcceptsVCSToolVersion(t *testing.T) {
	host := itHost(t)
	in := testInput(t, host, finding(hex64("a"), host.HostKey))
	in.ToolVersion = vcsToolVersion
	raw, _, err := Build(in, kOp)
	if err != nil {
		t.Fatalf("Build with a %d-byte VCS tool version: %v", len(vcsToolVersion), err)
	}
	s, err := Read(raw, testPeople(t))
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if s.Body.ToolVersion != vcsToolVersion {
		t.Fatalf("tool_version = %q, want %q", s.Body.ToolVersion, vcsToolVersion)
	}

	// Positive control: the limit still refuses a version that is too long.
	in.ToolVersion = strings.Repeat("v", MaxToolVersion+1)
	if _, _, err := Build(in, kOp); err == nil {
		t.Fatal("Build accepted a tool version over MaxToolVersion")
	}
}
