package assess

import (
	"archive/zip"
	"bytes"
	"flag"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/oit-cyber/fiach/internal/ingest/velociraptor"
)

var update = flag.Bool("update", false, "rewrite the testdata fixtures and golden files")

const (
	fixtureZip       = "testdata/collection.zip"
	fixtureInventory = "testdata/inventory.csv"
	fixtureHostID    = "9e8d7c6b-5a49-4382-8170-6f5e4d3c2b1a"
	fixtureRules     = `rule Fiach_Benign_Test { strings: $a = "FIACH-BENIGN-TEST-STRING" condition: $a }`
	// createTime is 2026-12-12T11:17:34.897412226Z.
	createTime = 1797074254897412226
)

// hitRows are the Fiach artifact rows of the fixture: one file and one
// process, then the end row. The file path holds a right-to-left override,
// as an attacker's name would.
var hitRows = `{"Fqdn":"ws-off-17.corp.example","Rule":"Fiach_Benign_Test","TargetKind":"file","FilePath":"C:\\Users\\Public\\inv\u202Etxt.exe","FileSHA256":"` + strings.Repeat("ab", 32) + `"}` + "\n" +
	`{"Fqdn":"ws-off-17.corp.example","Rule":"Fiach_Benign_Test","TargetKind":"process","Pid":4242,"ProcessStartTime":"2026-12-12T09:00:00Z"}` + "\n" +
	velociraptor.EndRow

// collectionZip builds a real-shaped Velociraptor 0.77.4 offline collection
// with rows as the Fiach artifact's results.
func collectionZip(t testing.TB, rows string) []byte {
	t.Helper()
	return collectionZipFor(t, rows, fixtureHostID)
}

// collectionZipFor is collectionZip from a host that reports hostID.
func collectionZipFor(t testing.TB, rows, hostID string) []byte {
	t.Helper()
	return collectionZipWith(t, rows, hostID, nil)
}

// collectionZipWith adds extra entries, by name, after the usual ones.
func collectionZipWith(t testing.TB, rows, hostID string, extra map[string]string) []byte {
	t.Helper()
	n := strings.Count(rows, "\n")
	files := []struct{ name, body string }{
		{"client_info.json", `{"Hostname":"ws-off-17","Fqdn":"ws-off-17.corp.example","HostID":"` + hostID + `","OS":"windows","IsAdmin":true}`},
		{"collection_context.json", fmt.Sprintf(`{"session_id":"F.FIXTURE01","request":{"artifacts":["%[1]s"],`+
			`"specs":[{"artifact":"%[1]s","parameters":{"env":[{"key":"Rules","value":%[2]q}]}}]},`+
			`"create_time":%[3]d,"total_collected_rows":%[4]d,"state":2,`+
			`"query_stats":[{"duration":9,"names_with_response":["%[1]s"],"log_rows":2,"result_rows":%[4]d}]}`,
			Artifact, fixtureRules, createTime, n)},
		{"log.json", `{"_ts":1797074254,"level":"DEFAULT","message":"Starting collection of ` + Artifact + `\n"}` + "\n" +
			fmt.Sprintf(`{"_ts":1797074255,"level":"DEFAULT","message":"Collected %d rows for %s\n"}`, n, Artifact) + "\n"},
		{"results/" + Artifact + ".json", rows},
	}
	for _, name := range slices.Sorted(maps.Keys(extra)) {
		files = append(files, struct{ name, body string }{name, extra[name]})
	}
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, f := range files {
		fw, err := w.Create(f.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write([]byte(f.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestWriteFixtures rewrites the committed fixtures with -update. The zip is
// committed, not built per run: a new Go version can change deflate output,
// and with it every hash in the golden report.
func TestWriteFixtures(t *testing.T) {
	if !*update {
		t.Skip("run with -update to rewrite the fixtures")
	}
	inv := "asset_id,client_id,fqdn,zone_class,critical,in_scope,host_id\n" +
		"WS-OFF-17,,ws-off-17.corp.example,IT,no,yes," + fixtureHostID + "\n" +
		"HMI-02,,hmi-02.plant.example,OT,yes,yes,\n"
	for name, body := range map[string][]byte{fixtureZip: collectionZip(t, hitRows), fixtureInventory: []byte(inv)} {
		if err := os.WriteFile(name, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
