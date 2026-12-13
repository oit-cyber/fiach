package graph

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"

	"github.com/dd0wney/graphdb/pkg/storage"

	"github.com/oit-cyber/fiach/internal/asset"
	"github.com/oit-cyber/fiach/internal/cve"
	"github.com/oit-cyber/fiach/internal/evidence"
	"github.com/oit-cyber/fiach/internal/zone"
)

// loader builds the plan of one load.
type loader struct {
	in  LoadInput
	p   *plan
	sum LoadSummary
	// products are the software and firmware rows, by Software key, that the
	// CVE pass tries.
	products map[string]cve.Product
	// contradictions holds, by asset ID, the zips that claimed the asset and
	// failed the identity check.
	contradictions map[string]*contradiction
}

// contradiction is the evidence against a claimed asset: the Collections
// that claimed it and the checks that failed.
type contradiction struct{ collections, mismatches map[string]bool }

func newLoader(in LoadInput) *loader {
	return &loader{in: in, p: newPlan(), products: map[string]cve.Product{}, contradictions: map[string]*contradiction{}}
}

// build reads every input, the bundle and the stored software. It writes
// nothing to the graph.
func (l *loader) build(s *Store) (*plan, LoadSummary, error) {
	l.addZones()
	if err := l.addInventory(); err != nil {
		return nil, LoadSummary{}, err
	}
	for i, ref := range l.in.Collections {
		if err := l.addCollection(i, ref); err != nil {
			return nil, LoadSummary{}, err
		}
	}
	l.markContradicted()
	if err := l.addMatches(s); err != nil {
		return nil, LoadSummary{}, err
	}
	for id := range l.p.nodes {
		if id.label == LabelHost {
			l.sum.Hosts++
		}
	}
	for id := range l.p.edges {
		if id.typ == EdgeFlowsTo || id.typ == EdgeRemoteLogon {
			l.sum.Edges++
		}
	}
	return l.p, l.sum, nil
}

func classText(c asset.Class) string {
	if c == asset.ClassIT {
		return "IT"
	}
	return "OT"
}

func addrTexts(ips []netip.Addr) []string {
	out := make([]string, len(ips))
	for i, ip := range ips {
		out[i] = ip.Unmap().String()
	}
	return out
}

func mustList(v any) storage.Value {
	val, err := listValue(v)
	if err != nil {
		// Only strings that the parsers already checked go in here.
		panic(err)
	}
	return val
}

// zonesOf returns the zones of an inventory asset, sorted by ID: the zone
// that the row names (if the register holds it) and the zone of each address.
func (l *loader) zonesOf(a asset.Asset) []zone.Zone {
	byID := map[string]zone.Zone{}
	if z, ok := l.in.Zones.ByID(a.Zone); ok {
		byID[z.ID] = z
	}
	for _, ip := range a.IPs {
		if z, ok := l.in.Zones.ZoneOf(ip); ok {
			byID[z.ID] = z
		}
	}
	zs := slices.Collect(maps.Values(byID))
	slices.SortFunc(zs, func(x, y zone.Zone) int { return cmp.Compare(x.ID, y.ID) })
	return zs
}

// zoneNode adds a Zone node.
func (l *loader) zoneNode(id, class string) nodeID {
	return l.p.node(LabelZone, Key(LabelZone, id), map[string]storage.Value{
		"id": storage.StringValue(id), "class": storage.StringValue(class),
	})
}

// assetHost adds the Host of an inventory asset and its zones. The class is
// OT unless the inventory says IT and no zone of the asset is OT: an
// IT-tagged asset inside an OT zone prefix counts as OT.
func (l *loader) assetHost(a asset.Asset) nodeID {
	zs := l.zonesOf(a)
	class := classText(a.Class)
	for _, z := range zs {
		if z.Class != asset.ClassIT {
			class = "OT"
		}
	}
	primary := ""
	if z, ok := l.in.Zones.ByID(a.Zone); ok {
		primary = z.ID
	} else if len(zs) > 0 {
		primary = zs[0].ID
	}
	id := l.p.node(LabelHost, Key(LabelHost, a.ID), map[string]storage.Value{
		"asset_id": storage.StringValue(a.ID),
		"class":    storage.StringValue(class),
		"zone":     storage.StringValue(primary),
		"ips":      mustList(addrTexts(a.IPs)),
		"critical": storage.BoolValue(a.Critical),
		"in_scope": storage.BoolValue(a.InScope),
	})
	for _, z := range zs {
		l.p.plainEdge(EdgeInZone, id, l.zoneNode(z.ID, classText(z.Class)), nil)
	}
	return id
}

// unverifiedHost adds the Host of a zip that the inventory does not confirm.
// It is its own Host, as asset.CollectionHostKey says, and it is OT.
func (l *loader) unverifiedHost(zipSHA, claimedID string) nodeID {
	id := l.p.node(LabelHost, Key(LabelHost, asset.CollectionHostKey(zipSHA)), map[string]storage.Value{
		"class":      storage.StringValue("OT"),
		"zone":       storage.StringValue(unknownZone),
		"claimed_id": storage.StringValue(claimedID),
		"in_scope":   storage.BoolValue(false), // the inventory does not hold it
	})
	l.p.plainEdge(EdgeInZone, id, l.zoneNode(unknownZone, unknownZone), nil)
	return id
}

// contradict records that a zip claimed an inventory asset and the identity
// check failed. A claim for an asset that the inventory does not hold marks
// nothing: there is no Host to mark.
func (l *loader) contradict(assetID, collection string, mismatches []string) {
	if !l.in.Inventory.ByID(assetID).Known {
		return
	}
	c, ok := l.contradictions[assetID]
	if !ok {
		c = &contradiction{collections: map[string]bool{}, mismatches: map[string]bool{}}
		l.contradictions[assetID] = c
	}
	c.collections[collection] = true
	for _, m := range mismatches {
		c.mismatches[m] = true
	}
}

// markContradicted flags each claimed Host with `contradicted_by` and
// `mismatches`, and makes it OT. It runs after every Host is in the plan, so
// that no later write of the Host puts its inventory class back. A Host is OT
// if the inventory says OT, or its zone is OT, or it is contradicted.
func (l *loader) markContradicted() {
	for _, id := range slices.Sorted(maps.Keys(l.contradictions)) {
		c := l.contradictions[id]
		l.p.node(LabelHost, Key(LabelHost, id), map[string]storage.Value{
			"class":           storage.StringValue("OT"),
			"contradicted_by": mustList(slices.Sorted(maps.Keys(c.collections))),
			"mismatches":      mustList(slices.Sorted(maps.Keys(c.mismatches))),
		})
	}
}

// peerHost adds the Host that an address stands for: an inventory asset, a
// host in one zone prefix, or an unknown peer. An unknown peer is OT.
func (l *loader) peerHost(addr netip.Addr) nodeID {
	addr = addr.Unmap()
	if a, ok := l.in.Inventory.ByIP(addr); ok {
		return l.assetHost(a)
	}
	text := addr.String()
	zoneID, class, zoneClass := unknownZone, "OT", unknownZone
	if z, ok := l.in.Zones.ZoneOf(addr); ok {
		zoneID, class, zoneClass = z.ID, classText(z.Class), classText(z.Class)
	}
	id := l.p.node(LabelHost, Key(LabelHost, zoneID, text), map[string]storage.Value{
		"class":    storage.StringValue(class),
		"zone":     storage.StringValue(zoneID),
		"ips":      mustList([]string{text}),
		"in_scope": storage.BoolValue(false), // no inventory row: outside the authority scope
	})
	l.p.plainEdge(EdgeInZone, id, l.zoneNode(zoneID, zoneClass), nil)
	return id
}

// softwareNode adds a Software node with its raw fields byte-exact, and
// remembers the product for the CVE pass.
func (l *loader) softwareNode(source, vendor, name, version string) nodeID {
	key := Key(LabelSoftware, source, vendor, name, version)
	l.products[key] = cve.Product{Source: source, Vendor: vendor, Name: name, Version: version}
	return l.p.node(LabelSoftware, key, map[string]storage.Value{
		"source":  storage.StringValue(source),
		"vendor":  storage.StringValue(vendor),
		"name":    storage.StringValue(name),
		"version": storage.StringValue(version),
	})
}

// addZones adds a Zone node for every zone of the register, and one CONDUIT
// edge for each (from zone, to zone) with the sorted set of proto/port
// services that the register declares. The register is not per collection,
// so nothing here depends on a Collection. Write replaces the whole stored
// conduit set with this one.
func (l *loader) addZones() {
	for _, z := range l.in.Zones.Zones() {
		l.zoneNode(z.ID, classText(z.Class))
	}
	type pair struct{ from, to string }
	services := map[pair][]string{}
	for _, c := range l.in.Zones.Conduits() {
		k := pair{c.From, c.To}
		services[k] = append(services[k], portKey(c.Proto, c.Port))
	}
	for k, svc := range services {
		slices.Sort(svc)
		l.p.plainEdge(EdgeConduit, nodeID{LabelZone, Key(LabelZone, k.from)}, nodeID{LabelZone, Key(LabelZone, k.to)}, map[string]storage.Value{
			"services": mustList(svc),
		})
	}
}

// addInventory adds every inventory asset, and the firmware of each asset
// that names its vendor, product and firmware. An OT device has no collection,
// so its firmware row is the only product that the CVE pass has for it. The
// INSTALLED edge of the firmware carries a reference to the inventory row.
func (l *loader) addInventory() error {
	var collector string
	for _, a := range l.in.Inventory.All() {
		host := l.assetHost(a)
		if a.Vendor == "" || a.Product == "" || a.Firmware == "" {
			continue
		}
		if l.in.InventorySHA256 == "" {
			return errors.New("graph: the inventory has a firmware row, so load needs InventorySHA256")
		}
		if collector == "" {
			var err error
			if collector, err = l.in.Store.Collector(l.in.InventorySHA256); err != nil {
				return fmt.Errorf("graph: read the collector hash of the inventory: %w", err)
			}
		}
		ref := evidence.Ref{
			InputSHA256: l.in.InventorySHA256, CollectorSHA256: collector,
			Offset: a.RowOffset, Length: a.RowLength, RecordSHA256: a.RowSHA256, Line: int64(a.RowLine),
		}
		// Read the row back: a wrong hash must not leave a reference that
		// points at other bytes. The error names the line, never the row.
		if _, err := l.in.Store.Read(ref); err != nil {
			return fmt.Errorf("graph: inventory line %d: the stored inventory does not hold the row: %w", a.RowLine, err)
		}
		refValue, err := listValue(ref)
		if err != nil {
			return err
		}
		sw := l.softwareNode("inventory", a.Vendor, a.Product, a.Firmware)
		l.p.plainEdge(EdgeInstalled, host, sw, map[string]storage.Value{"ref": refValue})
	}
	return nil
}

func (l *loader) fail(i int, err error) error {
	return fmt.Errorf("graph: collection %d: %w", i, err)
}
