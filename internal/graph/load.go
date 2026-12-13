package graph

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/oit-cyber/fiach/internal/asset"
	"github.com/oit-cyber/fiach/internal/cve"
	"github.com/oit-cyber/fiach/internal/evidence"
	"github.com/oit-cyber/fiach/internal/ingest/velociraptor"
	"github.com/oit-cyber/fiach/internal/report"
	"github.com/oit-cyber/fiach/internal/zone"
)

// The Fiach artifacts that a collection holds.
const (
	artifactConnections = "Custom.Fiach.Connections"
	artifactLogons      = "Custom.Fiach.Logons"
	artifactSoftware    = "Custom.Fiach.Software"
	artifactYaraHits    = "Custom.Fiach.YaraHits"
)

// Collection status values.
const (
	statusOpen     = "open"
	statusComplete = "complete"
)

// gapRowsRejected is a coverage gap that Load adds: the parser refused rows,
// so the host's data is not whole. The text is fixed.
const gapRowsRejected = "the parser rejected some rows: they are not in the graph"

// LoadInput is everything that one load reads. Load never reads a path: the
// zips come from the evidence store by hash.
type LoadInput struct {
	Store     *evidence.Store
	Inventory *asset.Inventory
	// InventorySHA256 is the evidence input SHA of the inventory file, which
	// the caller puts in the evidence store. Each firmware edge points at its
	// inventory row through it. It may be empty only if no asset has a
	// firmware row.
	InventorySHA256 string
	// ZonesSHA256 and ConduitsSHA256 are the evidence input SHAs of the zone
	// register and the conduit list, which the caller puts in the evidence
	// store. A load records them with the inventory hash, so that a report
	// names the inputs of the last load. Empty means not recorded.
	ZonesSHA256, ConduitsSHA256 string
	Zones                       *zone.Register
	// Bundle is nil for a load with no CVE pass.
	Bundle *cve.Bundle
	// Aliases is the alias table, or nil when there is no alias file. The
	// loader takes the SHA-256 of the table from the table itself, never from
	// the caller. It is part of the key that a CVE result is trusted by, so a
	// changed table makes the stored matches stale.
	Aliases     *cve.Aliases
	Collections []CollectionRef
	Limits      velociraptor.CollectionLimits
}

// CollectionRef names one stored zip and the asset that the responder says
// it came from. The zip must confirm that asset (see asset.VerifyCollection).
type CollectionRef struct{ ZipSHA256, AssetID string }

// HostCoverage says what one collection gave for its host. A Host with no
// connections is not a Host with no paths: the queries print this beside
// every result.
type HostCoverage struct {
	HostKey, AssetID string
	// Collected is true when a complete Collection supplied the host. A
	// query fills it.
	Collected bool
	Verified  bool
	// Complete is true only for a verified host whose collection has no gap
	// and no rejected row.
	Complete                      bool
	Connections, Logons, Software bool // at least one row was read
	Gaps                          []string
	// Contradicted and Mismatches: see HostRef. A query fills them. A load
	// summary leaves them empty.
	Contradicted bool
	Mismatches   []string
	// Former: see HostRef. A query fills it.
	Former bool
}

// LoadSummary reports one load. Hosts is the Host nodes that the load wrote,
// Edges the FLOWS_TO and REMOTE_LOGON edges, and Vulnerabilities the CVEs
// that matched a product. CVE is false when the load had no bundle: then no
// match was tried. SkippedPeers counts rows that gave no edge because the
// remote address was loopback, link-local, multicast, unspecified or the
// host itself.
type LoadSummary struct {
	Hosts, Edges, Vulnerabilities, SkippedPeers int
	CVE                                         bool
	// InventoryVersion is the header version of the inventory: 2 or 3. A
	// version 2 inventory has no zones and no OT firmware.
	InventoryVersion int
	Coverage         []HostCoverage
	Rejected         []report.RejectedRow
}

// Load reads the stored zips and writes them, the zones and the CVE matches
// into the store. It reads and checks everything first, including the whole
// CVE bundle, and writes nothing if any of that fails. The writes then follow
// hunter-killer.md: each Collection node is written open, then the data, then
// each Collection is set complete in one write that also stores its coverage
// and finding IDs. A query ignores the data of a collection that is still open
// (see View, VisibleOutgoing and CoverageOf), so a load that stops half-way
// leaves nothing for a query, and a rerun finishes it. A View that was taken
// before a Load began returns ErrStaleView from then on: a caller takes a new
// View after the Load.
func (s *Store) Load(in LoadInput) (LoadSummary, error) {
	// The generation moves before any read or write, so a View that was made
	// before this Load is stale for the whole of it and after it.
	s.loadGen.Add(1)
	if err := in.check(); err != nil {
		return LoadSummary{}, err
	}
	p, sum, err := newLoader(in).build(s)
	if err != nil {
		return LoadSummary{}, err
	}
	if err := s.write(p); err != nil {
		return LoadSummary{}, err
	}
	return sum, nil
}

func (in LoadInput) check() error {
	switch {
	case in.Store == nil:
		return errors.New("graph: load needs an evidence store")
	case in.Limits.MaxEntries <= 0:
		return errors.New("graph: load needs collection limits")
	}
	for _, f := range []struct{ what, sha string }{
		{"inventory", in.InventorySHA256}, {"zone register", in.ZonesSHA256}, {"conduit list", in.ConduitsSHA256},
	} {
		if f.sha == "" {
			continue
		}
		if !evidence.IsSHA256Hex(f.sha) {
			return fmt.Errorf("graph: the %s hash is not a lowercase hex SHA-256", f.what)
		}
		if _, err := in.Store.Collectors(f.sha); err != nil {
			return fmt.Errorf("graph: the %s hash names no file in the evidence store: %w", f.what, err)
		}
	}
	if _, clash := in.Zones.ByID(unknownZone); clash {
		return fmt.Errorf("graph: the zone register uses the reserved zone ID %q", unknownZone)
	}
	if err := CheckInventoryZones(in.Inventory, in.Zones); err != nil {
		return err
	}
	seen := map[string]int{}
	for i, c := range in.Collections {
		if err := CheckCollectionRef(c); err != nil {
			return fmt.Errorf("graph: collection %d: %w", i, err)
		}
		// One zip is one Collection: a second entry would add its rows to the
		// same part again.
		if first, dup := seen[c.ZipSHA256]; dup {
			return fmt.Errorf("graph: collection %d: the same zip as collection %d", i, first)
		}
		seen[c.ZipSHA256] = i
	}
	return nil
}

// CheckInventoryZones refuses an inventory whose zone cell names a zone that
// the register does not hold. Without it, the asset would lose that zone
// without notice, and an IT-tagged asset with a typo in its OT zone would
// stay IT. The error names the first such line and the rule, never the cell.
func CheckInventoryZones(inv *asset.Inventory, zones *zone.Register) error {
	line := 0
	for _, a := range inv.All() {
		if a.Zone == "" {
			continue
		}
		if _, ok := zones.ByID(a.Zone); !ok && (line == 0 || a.RowLine < line) {
			line = a.RowLine
		}
	}
	if line != 0 {
		return fmt.Errorf("graph: inventory line %d: the zone names no zone of the register", line)
	}
	return nil
}

// sortedNodeIDs returns the keys of m in nodeID order.
func sortedNodeIDs[V any](m map[nodeID]V) []nodeID {
	ids := make([]nodeID, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, nodeID.compare)
	return ids
}

// CheckCollectionRef refuses a ref that the store must not take. The asset ID
// comes from an operator file and becomes claimed_id, so it must be valid
// UTF-8 with no control byte and no more than asset.MaxIDLen bytes: a bad ID
// would otherwise make every later report fail. An error names the rule only,
// never the bytes of the ID.
func CheckCollectionRef(c CollectionRef) error {
	if !evidence.IsSHA256Hex(c.ZipSHA256) {
		return errors.New("the zip hash is not a lowercase hex SHA-256")
	}
	switch id := c.AssetID; {
	case id == "":
		return errors.New("no asset ID")
	case len(id) > asset.MaxIDLen:
		return fmt.Errorf("the asset ID is longer than %d bytes", asset.MaxIDLen)
	case !utf8.ValidString(id):
		return errors.New("the asset ID is not valid UTF-8")
	case strings.ContainsFunc(id, unicode.IsControl):
		return errors.New("the asset ID holds a control character")
	}
	return nil
}
