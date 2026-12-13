package graph

import (
	"bytes"
	"strings"
	"testing"
)

// Two zips from two collector binaries hold the same empty artifact: the
// same bytes under two collectors. The load takes both, and each reference
// reads back with its own collector.
func TestLoad_OneInputFromTwoCollectors(t *testing.T) {
	e := newLoadEnv(t, invWS, invWS3, invP1)
	empty := map[string]string{artifactConnections: "", artifactLogons: "", artifactSoftware: "", artifactYaraHits: ""}
	first := e.ref(buildZip(t, wsEng1, empty), "WS-ENG-1")
	otherCollector := strings.Repeat("d", 64)
	in, err := e.ev.Put(bytes.NewReader(buildZip(t, ws3, empty)), otherCollector)
	if err != nil {
		t.Fatal(err)
	}
	second := CollectionRef{ZipSHA256: in.SHA256, AssetID: "WS-ENG-3"}
	if _, err := e.s.Load(e.input(first, second)); err != nil {
		t.Fatalf("Load: %v", err)
	}
	for _, id := range []string{"WS-ENG-1", "WS-ENG-3"} {
		if cov := e.coverage(id); !cov.Collected || !cov.Verified {
			t.Errorf("%s coverage = %+v, want collected and verified", id, cov)
		}
	}
}
