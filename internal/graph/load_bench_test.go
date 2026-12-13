package graph

import (
	"fmt"
	"strings"
	"testing"

	"github.com/oit-cyber/fiach/internal/asset"
	"github.com/oit-cyber/fiach/internal/evidence"
	"github.com/oit-cyber/fiach/internal/ingest/velociraptor"
)

const (
	benchSoftware = 20_000
	benchRecords  = 50_000
)

// BenchmarkLoad loads 20,000 inventory firmware rows (one Software node each)
// against a bundle of 50,000 synthetic records. The first benchSoftware
// records list one product each, so the match work and the node writes both
// run at the size that a large site gives. Run it with -benchtime 1x.
func BenchmarkLoad(b *testing.B) {
	var inv strings.Builder
	inv.WriteString(invHeader)
	for i := range benchSoftware {
		fmt.Fprintf(&inv, "A%05d,,a%05d.plant.example,OT,no,yes,,,,Vendor %d,Product %d,1.0.%d\n", i, i, i%500, i, i%10)
	}
	assets, rej, err := asset.Load(strings.NewReader(inv.String()))
	if err != nil || len(rej) != 0 {
		b.Fatalf("asset.Load: rej=%d err=%v", len(rej), err)
	}
	records := make([]string, benchRecords)
	for i := range records {
		records[i] = fmt.Sprintf(`{"id":"CVE-2099-%06d","affected":[{"source":"cna","vendor":"Vendor %d","product":"Product %d","versions":[{"version":"1.0.0","status":"affected","lessThan":"2.0.0","versionType":"semver"}]}],"solutions":["Upgrade."]}`, i, i%500, i)
	}
	bundle, _, _ := bundleFile(b, records...)
	ev, err := evidence.Open(b.TempDir(), 64<<20)
	if err != nil {
		b.Fatal(err)
	}
	invIn, err := ev.Put(strings.NewReader(inv.String()), collectorSH)
	if err != nil {
		b.Fatal(err)
	}

	for b.Loop() {
		b.StopTimer()
		s, err := OpenEphemeral(b.TempDir(), "cust-bench")
		if err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
		sum, err := s.Load(LoadInput{Store: ev, Inventory: assets, InventorySHA256: invIn.SHA256, Bundle: bundle, Limits: velociraptor.DefaultCollectionLimits})
		b.StopTimer()
		if err != nil {
			b.Fatalf("Load: %v", err)
		}
		if sum.Vulnerabilities != benchSoftware {
			b.Fatalf("Vulnerabilities = %d, want %d", sum.Vulnerabilities, benchSoftware)
		}
		if err := s.Close(); err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
	}
}
