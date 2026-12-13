package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"testing"
)

// autoWant is the verdict a Finding that passes every check gets in this build.
func autoWant() Verdict {
	if autoBuilt {
		return Auto
	}
	return NeedsApproval
}

// autoReason is the reason that goes with autoWant.
func autoReason() Reason {
	if autoBuilt {
		return ReasonAllChecksPassed
	}
	return ReasonAutoNotBuilt
}

// TestAutoBuilt_MatchesTag makes sure the build tag really selects the
// constant. make test sets FIACH_EXPECT_AUTO=1 for the fiach_auto run, so a
// tag that silently fails to apply turns this red instead of skipping the
// Auto rows.
func TestAutoBuilt_MatchesTag(t *testing.T) {
	want := os.Getenv("FIACH_EXPECT_AUTO") == "1"
	if autoBuilt != want {
		t.Fatalf("autoBuilt = %t, FIACH_EXPECT_AUTO wants %t", autoBuilt, want)
	}
}

// TestPolicyHash_NamesBuild makes sure the hash input names the build, so a
// log line shows whether an Auto-capable binary made the decision.
func TestPolicyHash_NamesBuild(t *testing.T) {
	input := fmt.Sprintf("fiach/policy/v1\nstop=false\nlive=false\nauto=%t\nmaxage=0\nwindow=0\n", autoBuilt)
	sum := sha256.Sum256([]byte(input))
	if got, want := (Policy{}).Hash(), hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("Hash = %s, want %s", got, want)
	}
}
