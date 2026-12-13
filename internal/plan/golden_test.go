//go:build !fiach_auto

// The fixtures pin the release-build plan format. Policy.Hash includes
// whether the build has the fiach_auto tag, so a tagged build writes a
// different policy_hash by design and cannot match these bytes.

package plan

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/oit-cyber/fiach/internal/asset"
)

// goldenCases build the same plan bytes as the code that wrote the fixtures.
// The fixtures came from Build before the Class type existed, so a match
// proves that the JSON form of the asset class and the actions did not change.
var goldenCases = map[string]func(testing.TB) (asset.Asset, string){
	"golden-it.plan": func(t testing.TB) (asset.Asset, string) { return itHost(t), "it" },
	"golden-ot.plan": func(t testing.TB) (asset.Asset, string) { return otHost(t), "ot" },
}

func goldenBuild(t testing.TB, host asset.Asset) []byte {
	t.Helper()
	hk := host.HostKey
	raw, _, err := Build(testInput(t, host, finding(hex64("a"), hk), finding(hex64("b"), hk)), kOp)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestGolden_PlanBytesUnchanged(t *testing.T) {
	for name, mk := range goldenCases {
		t.Run(name, func(t *testing.T) {
			host, class := mk(t)
			want, err := os.ReadFile(filepath.Join("testdata", name)) //nolint:gosec // name comes from the fixed goldenCases keys
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Read(want, testPeople(t)); err != nil {
				t.Fatalf("Read refused the fixture: %v", err)
			}
			if !bytes.Contains(want, []byte(`"asset_class":"`+class+`"`)) {
				t.Errorf("fixture lacks asset_class %q", class)
			}
			if got := goldenBuild(t, host); !bytes.Equal(got, want) {
				t.Errorf("fresh build differs from the fixture:\n got %s\nwant %s", got, want)
			}
		})
	}
}

func TestKnownAction(t *testing.T) {
	for _, a := range []string{ActionKill, ActionQuarantine, ActionIsolate} {
		if !KnownAction(a) {
			t.Errorf("KnownAction(%q) = false", a)
		}
	}
	for _, a := range []string{"", "Kill-process", "kill-process ", "reboot"} {
		if KnownAction(a) {
			t.Errorf("KnownAction(%q) = true", a)
		}
	}
}
