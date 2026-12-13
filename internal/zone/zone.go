// Package zone loads the site's network zone register and the conduits that
// the site declares between zones (the IEC 62443 zones and conduits
// model).
//
// A host gets its zone from its IP address. A flow between two zones is
// declared only when a conduit row names that direction, protocol and port.
// Both files fail whole on any error: a register that is partly read would
// place hosts by guesswork.
package zone

import (
	"bytes"
	"cmp"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/oit-cyber/fiach/internal/asset"
)

// Limits on the zone and conduit files.
const (
	MaxBytes = 4 << 20
	MaxRows  = 10_000
	// maxPrefixesPerRow bounds the prefixes in one cidrs cell. The overlap
	// check is therefore bounded by MaxRows * maxPrefixesPerRow.
	maxPrefixesPerRow = 64
	// maxTextLen bounds the description cells.
	maxTextLen = 256
)

// ErrTooLarge means a file is above MaxBytes or MaxRows.
var ErrTooLarge = errors.New("zone: file exceeds the size limit")

// The headers are exact. A file with any other header fails whole.
var (
	zoneColumns    = []string{"zone_id", "zone_class", "cidrs", "description"}
	conduitColumns = []string{"from_zone", "to_zone", "protocol", "port", "description"}
	// zoneIDPattern allows 1 to 64 bytes of ASCII letters, digits, "-", "_"
	// and ".".
	zoneIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

// Zone is one network zone. Its prefixes do not overlap any other zone's
// prefixes.
type Zone struct {
	ID          string
	Class       asset.Class
	Prefixes    []netip.Prefix
	Description string
}

// Conduit is one flow that the site declares from one zone to another.
type Conduit struct {
	From, To, Proto string
	Port            uint16
	Description     string
}

// conduitKey is the part of a Conduit that a flow must match. The
// description does not take part.
type conduitKey struct {
	from, to, proto string
	port            uint16
}

func (c Conduit) key() conduitKey {
	return conduitKey{from: c.From, to: c.To, proto: c.Proto, port: c.Port}
}

// span is one prefix and the zone that owns it.
type span struct {
	prefix netip.Prefix
	zoneID string
	// line is the row that gave the prefix. It names the row in an error.
	line int
}

// Register holds the zones and the declared conduits. A nil Register holds
// no zones and declares no conduit, so every lookup fails closed.
type Register struct {
	zones map[string]Zone
	// spans are sorted by the first address of each prefix. No two spans
	// overlap, so ZoneOf needs one binary search.
	spans    []span
	conduits map[conduitKey]Conduit
}

// row is one data row and the line it starts on. Its cells are copied,
// because the csv reader reuses its record.
type row struct {
	line  int
	cells []string
}

// LoadZones reads the zone register CSV with the exact header
// zone_id,zone_class,cidrs,description. A file that is too large, is not
// valid CSV or UTF-8, has another header, or has any bad row fails whole,
// and no register is returned.
func LoadZones(r io.Reader) (*Register, error) {
	rows, err := readTable(r, zoneColumns)
	if err != nil {
		return nil, err
	}
	reg := &Register{
		zones:    make(map[string]Zone, len(rows)),
		conduits: map[conduitKey]Conduit{},
	}
	ids := make(map[string]int, len(rows))
	for _, rw := range rows {
		z, err := parseZoneRow(rw)
		if err != nil {
			return nil, err
		}
		if first, dup := ids[z.ID]; dup {
			return nil, fmt.Errorf("zone: zone_id appears on more than one row, lines %d and %d", first, rw.line)
		}
		ids[z.ID] = rw.line
		reg.zones[z.ID] = z
		for _, p := range z.Prefixes {
			reg.spans = append(reg.spans, span{prefix: p, zoneID: z.ID, line: rw.line})
		}
	}
	if err := sortAndCheckSpans(reg.spans); err != nil {
		return nil, err
	}
	return reg, nil
}

// LoadConduits reads the conduit CSV with the exact header
// from_zone,to_zone,protocol,port,description and adds its conduits to the
// register. Every row must name known zones. A bad file fails whole and adds
// no conduit.
func (reg *Register) LoadConduits(r io.Reader) error {
	if reg == nil {
		return errors.New("zone: register is nil")
	}
	rows, err := readTable(r, conduitColumns)
	if err != nil {
		return err
	}
	// Every row is parsed before any conduit is added, so a bad row adds none.
	added := make(map[conduitKey]Conduit, len(rows))
	for _, rw := range rows {
		c, err := parseConduitRow(rw, reg.zones)
		if err != nil {
			return err
		}
		added[c.key()] = c
	}
	if reg.conduits == nil {
		reg.conduits = make(map[conduitKey]Conduit, len(added))
	}
	maps.Copy(reg.conduits, added)
	return nil
}

// ZoneOf returns the zone that holds the address. An IPv4-mapped IPv6
// address finds the IPv4 zone. The bool is false when no zone holds the
// address, or for a nil Register.
func (reg *Register) ZoneOf(ip netip.Addr) (Zone, bool) {
	if reg == nil {
		return Zone{}, false
	}
	ip = ip.Unmap()
	// The spans do not overlap, so only the last span that starts at or
	// before ip can hold it.
	i := sort.Search(len(reg.spans), func(i int) bool {
		return reg.spans[i].prefix.Addr().Compare(ip) > 0
	})
	if i == 0 {
		return Zone{}, false
	}
	s := reg.spans[i-1]
	if !s.prefix.Contains(ip) {
		return Zone{}, false
	}
	return reg.ByID(s.zoneID)
}

// ByID returns a copy of the zone with the given ID. The bool is false for an
// unknown ID, or for a nil Register.
func (reg *Register) ByID(id string) (Zone, bool) {
	if reg == nil {
		return Zone{}, false
	}
	z, ok := reg.zones[id]
	if !ok {
		return Zone{}, false
	}
	z.Prefixes = slices.Clone(z.Prefixes)
	return z, true
}

// Zones returns a copy of every zone, sorted by ID. A nil Register has none.
func (reg *Register) Zones() []Zone {
	if reg == nil {
		return nil
	}
	out := make([]Zone, 0, len(reg.zones))
	for _, z := range reg.zones {
		z.Prefixes = slices.Clone(z.Prefixes)
		out = append(out, z)
	}
	slices.SortFunc(out, func(a, b Zone) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// Conduits returns a copy of every declared conduit, sorted by from zone, to
// zone, protocol and port. A nil Register has none.
func (reg *Register) Conduits() []Conduit {
	if reg == nil {
		return nil
	}
	out := make([]Conduit, 0, len(reg.conduits))
	for _, c := range reg.conduits {
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b Conduit) int {
		return cmp.Or(
			strings.Compare(a.From, b.From), strings.Compare(a.To, b.To),
			strings.Compare(a.Proto, b.Proto), cmp.Compare(a.Port, b.Port))
	})
	return out
}

// Declared reports whether a conduit declares the flow from one zone to the
// other, with the protocol and the port. The direction matters: a conduit
// from A to B does not declare a flow from B to A.
func (reg *Register) Declared(from, to, proto string, port uint16) bool {
	if reg == nil {
		return false
	}
	_, ok := reg.conduits[conduitKey{from: from, to: to, proto: proto, port: port}]
	return ok
}

// readTable reads a CSV file with the wanted header and returns its data rows.
// The field count is fixed by the header, so a short or long row is a CSV
// error.
func readTable(r io.Reader, want []string) ([]row, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("zone: read file: %w", err)
	}
	if len(data) > MaxBytes {
		return nil, fmt.Errorf("%w: more than %d bytes", ErrTooLarge, MaxBytes)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("zone: file is not valid UTF-8")
	}
	// Spreadsheet programs often save CSV with a UTF-8 byte-order mark.
	data = bytes.TrimPrefix(data, []byte("\ufeff"))

	cr := csv.NewReader(bytes.NewReader(data))
	cr.ReuseRecord = true
	head, err := cr.Read()
	if err != nil {
		return nil, csvError(err)
	}
	if !slices.Equal(head, want) {
		return nil, fmt.Errorf("zone: header is not the expected header %v", want)
	}
	cr.FieldsPerRecord = len(want)

	var rows []row
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			return rows, nil
		}
		if err != nil {
			return nil, csvError(err)
		}
		if len(rows) == MaxRows {
			return nil, fmt.Errorf("%w: more than %d rows", ErrTooLarge, MaxRows)
		}
		line, _ := cr.FieldPos(0)
		rows = append(rows, row{line: line, cells: slices.Clone(rec)})
	}
}

func parseZoneRow(r row) (Zone, error) {
	id, classCell, cidrs, desc := r.cells[0], r.cells[1], r.cells[2], r.cells[3]
	if !zoneIDPattern.MatchString(id) {
		return Zone{}, fieldErr(r.line, "zone_id", "invalid")
	}
	// Exact tokens only, as the asset inventory reads them. A near miss is a
	// typo, so it is rejected rather than read as either class.
	var class asset.Class
	switch classCell {
	case "IT":
		class = asset.ClassIT
	case "OT":
		class = asset.ClassOT
	default:
		return Zone{}, fieldErr(r.line, "zone_class", "not IT or OT")
	}
	prefixes, err := parsePrefixes(r.line, cidrs)
	if err != nil {
		return Zone{}, err
	}
	if len(desc) > maxTextLen {
		return Zone{}, fieldErr(r.line, "description", "longer than 256 bytes")
	}
	return Zone{ID: id, Class: class, Prefixes: prefixes, Description: desc}, nil
}

// parsePrefixes reads the cidrs cell: prefixes separated by single spaces.
// Each prefix must be in masked form and must not be an IPv4-mapped IPv6
// prefix, so one network has one spelling.
func parsePrefixes(line int, cell string) ([]netip.Prefix, error) {
	if cell == "" {
		return nil, fieldErr(line, "cidrs", "empty")
	}
	// Counting the spaces first bounds the work before any prefix is parsed.
	if strings.Count(cell, " ")+1 > maxPrefixesPerRow {
		return nil, fieldErr(line, "cidrs", "more than 64 prefixes")
	}
	fields := strings.Split(cell, " ")
	prefixes := make([]netip.Prefix, 0, len(fields))
	for _, field := range fields {
		if field == "" {
			return nil, fieldErr(line, "cidrs", "empty element")
		}
		p, err := netip.ParsePrefix(field)
		if err != nil {
			return nil, fieldErr(line, "cidrs", "not a prefix")
		}
		if p != p.Masked() {
			return nil, fieldErr(line, "cidrs", "prefix is not in masked form")
		}
		if p.Addr().Is4In6() {
			return nil, fieldErr(line, "cidrs", "prefix is IPv4-mapped IPv6")
		}
		prefixes = append(prefixes, p)
	}
	return prefixes, nil
}

func parseConduitRow(r row, zones map[string]Zone) (Conduit, error) {
	from, to, proto, port, desc := r.cells[0], r.cells[1], r.cells[2], r.cells[3], r.cells[4]
	if err := knownZone(r.line, "from_zone", from, zones); err != nil {
		return Conduit{}, err
	}
	if err := knownZone(r.line, "to_zone", to, zones); err != nil {
		return Conduit{}, err
	}
	if proto != "tcp" && proto != "udp" {
		return Conduit{}, fieldErr(r.line, "protocol", "not tcp or udp")
	}
	// Port 0 is not a port, and ParseUint with bit size 16 refuses 65536 and
	// any sign or space.
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return Conduit{}, fieldErr(r.line, "port", "not 1 to 65535")
	}
	if len(desc) > maxTextLen {
		return Conduit{}, fieldErr(r.line, "description", "longer than 256 bytes")
	}
	return Conduit{From: from, To: to, Proto: proto, Port: uint16(n), Description: desc}, nil
}

// knownZone checks that a conduit cell names a zone in the register.
func knownZone(line int, column, id string, zones map[string]Zone) error {
	if !zoneIDPattern.MatchString(id) {
		return fieldErr(line, column, "invalid")
	}
	if _, ok := zones[id]; !ok {
		return fieldErr(line, column, "names no zone")
	}
	return nil
}

// compareSpans orders by first address, then by the shorter prefix first, so
// a prefix comes before the prefixes that it may contain.
func compareSpans(a, b span) int {
	if c := a.prefix.Addr().Compare(b.prefix.Addr()); c != 0 {
		return c
	}
	return a.prefix.Bits() - b.prefix.Bits()
}

// sortAndCheckSpans sorts the spans and rejects any two that overlap. Each
// prefix is a CIDR block, so two blocks overlap only when one holds the
// other's first address. Keeping the outermost block seen so far is enough to
// find every overlap in one pass.
func sortAndCheckSpans(spans []span) error {
	slices.SortFunc(spans, compareSpans)
	var outer *span
	for i := range spans {
		s := &spans[i]
		if outer != nil && outer.prefix.Contains(s.prefix.Addr()) {
			lo, hi := min(outer.line, s.line), max(outer.line, s.line)
			if lo == hi {
				return fmt.Errorf("zone: cidrs overlap within line %d", lo)
			}
			return fmt.Errorf("zone: cidrs overlap, lines %d and %d", lo, hi)
		}
		outer = s
	}
	return nil
}

// fieldErr names the line, the column and the rule. It never carries the
// cell's text.
func fieldErr(line int, column, rule string) error {
	return fmt.Errorf("zone: line %d, column %s: %s", line, column, rule)
}

// csvError keeps the line number of a CSV error and drops its text, which can
// quote the file.
func csvError(err error) error {
	if pe, ok := errors.AsType[*csv.ParseError](err); ok {
		return fmt.Errorf("zone: CSV error on line %d: %w", pe.Line, pe.Err)
	}
	if errors.Is(err, io.EOF) {
		return errors.New("zone: file is empty")
	}
	return errors.New("zone: read CSV failed")
}
