package assess

import (
	"encoding/json/v2"
	"os"
	"strings"
	"testing"

	"github.com/oit-cyber/fiach/internal/ingest/velociraptor"
)

// artifactPath is the collection artifact that makes the rows this package
// reads. The parser and the artifact are two halves of one contract.
const artifactPath = "../../artifacts/Custom.Fiach.YaraHits.yaml"

// artifactGaps lists each part of the row contract that def does not hold.
// It is text matching, not VQL parsing: it catches an edit to one half of
// the contract that the other half does not follow.
func artifactGaps(t *testing.T, def string) []string {
	t.Helper()
	var end map[string]string
	if err := json.Unmarshal([]byte(strings.TrimSpace(velociraptor.EndRow)), &end); err != nil || len(end) != 1 {
		t.Fatalf("EndRow is not one JSON string member: %v", err)
	}
	want := []string{
		"name: " + Artifact + "\n",
		"- name: " + rulesParam + "\n",
		"AS Fqdn", "Rule,",
		`"file" AS TargetKind`, "AS FilePath", "AS FileSHA256",
		`"process" AS TargetKind`, "Pid,", "AS ProcessStartTime",
		// The collector always matches its own rules text in memory.
		"Pid != getpid()",
	}
	for k, v := range end {
		want = append(want, `"`+v+`" AS `+k)
	}
	var gaps []string
	for _, w := range want {
		if !strings.Contains(def, w) {
			gaps = append(gaps, w)
		}
	}
	return gaps
}

func TestArtifact_MatchesTheRowContract(t *testing.T) {
	b, err := os.ReadFile(artifactPath)
	if err != nil {
		t.Fatal(err)
	}
	def := string(b)
	if gaps := artifactGaps(t, def); len(gaps) != 0 {
		t.Fatalf("the artifact lacks %q", gaps)
	}

	// Positive control: each removal is caught.
	for _, cut := range []string{"Pid != getpid()", `"fiach.end.v1" AS FiachEnd`, "- name: Rules\n"} {
		if gaps := artifactGaps(t, strings.Replace(def, cut, "", 1)); len(gaps) == 0 {
			t.Errorf("a definition without %q passed", cut)
		}
	}
}
