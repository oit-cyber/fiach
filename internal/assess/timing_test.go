package assess

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/oit-cyber/fiach/internal/ingest/velociraptor"
)

// The kit must turn a collection into findings in under 10 minutes on a
// laptop, offline. This test runs the whole pipeline on 200,000 hit rows,
// far more than a real YARA scan returns, and fails at a tenth of the
// target so that a slow change shows long before it matters.
func TestRun_TimeBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test: skipped with -short")
	}
	const rows = 200_000
	var b strings.Builder
	for i := range rows {
		fmt.Fprintf(&b, `{"Fqdn":"ws-off-17.corp.example","Rule":"Fiach_Benign_Test","TargetKind":"file","FilePath":"C:\\data\\f%07d.bin","FileSHA256":"%064x"}`+"\n", i, i)
	}
	b.WriteString(velociraptor.EndRow)
	zip := collectionZip(t, b.String())

	start := time.Now()
	r := run(t, zip, config(t, "WS-OFF-17"))
	js, err := r.JSON()
	if err != nil {
		t.Fatal(err)
	}
	md := r.Markdown()
	took := time.Since(start)

	if len(r.Findings) != rows || !r.Collection.Complete {
		t.Fatalf("findings=%d complete=%v gaps=%q", len(r.Findings), r.Collection.Complete, r.Collection.Gaps)
	}
	t.Logf("%d rows, zip %d bytes, report %d+%d bytes: %v", rows, len(zip), len(js), len(md), took)
	if budget := time.Minute; took > budget {
		t.Fatalf("took %v, budget %v", took, budget)
	}
}
