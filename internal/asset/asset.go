// Package asset loads the customer's asset inventory and classifies each
// asset as IT or OT.
//
// The rule that keeps OT safe lives here: an asset is IT only when its
// inventory row says exactly "IT". Anything else (an unknown client, a
// rejected row, a duplicate, the zero Asset) is OT and outside the authority
// scope, so the response policy refuses it or asks a person.
//
// Identity lives here too. A Velociraptor client is found by its client ID.
// An offline collection is found by the asset_id the responder gives, and
// only when the collection's own hostname, FQDN and HostID all match that
// inventory row; anything else is an unverified host.
package asset

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// Limits on the inventory file.
const (
	MaxInventoryBytes = 16 << 20
	MaxRows           = 200_000
	// MaxIDLen bounds an asset ID.
	MaxIDLen   = 64
	maxFQDNLen = 253
	// maxTextLen bounds the vendor, product and firmware cells. The zone
	// cell is a zone ID of at most 64 bytes.
	maxTextLen = 256
	// maxIPsPerRow bounds the addresses in one ips cell.
	maxIPsPerRow = 64
)

// ErrTooLarge means the inventory is above MaxInventoryBytes or MaxRows.
var ErrTooLarge = errors.New("asset: inventory exceeds the size limit")

// columns is the version 2 header, in order.
var columns = []string{"asset_id", "client_id", "fqdn", "zone_class", "critical", "in_scope", "host_id"}

// columnsV3 is the version 3 header: version 2 plus the address, zone and
// device columns.
var columnsV3 = []string{"asset_id", "client_id", "fqdn", "zone_class", "critical", "in_scope", "host_id", "ips", "zone", "vendor", "product", "firmware"}

var (
	assetIDPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	clientIDPattern = regexp.MustCompile(`^C\.[0-9a-f]{16}$`)
	hostIDPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:{}-]{0,127}$`)
	labelPattern    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,63}$`)
	// zonePattern is the zone ID form of the zone register (internal/zone).
	zonePattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

// Class is an asset's zone class. The zero value is OT, so an Asset that
// nobody filled in fails closed.
type Class int

// Zone classes.
const (
	ClassOT Class = iota
	ClassIT
)

// Asset is one inventory entry. The zero value is unknown, OT and out of
// scope.
type Asset struct {
	// HostKey is the host this Asset was resolved for, as detect.Finding
	// names it. Policy refuses a Finding whose HostKey differs.
	HostKey  string
	ID       string
	ClientID string
	FQDN     string
	Class    Class
	Critical bool
	InScope  bool
	// Known is true only for an asset from an accepted inventory row.
	Known bool
	// HostID is the operating system's host ID that Velociraptor reports,
	// from the inventory. Empty means the host is not enrolled.
	HostID string
	// IPs are the addresses the inventory gives for the host. Each one is
	// unmapped and has no zone.
	IPs []netip.Addr
	// Zone is the network zone name from the inventory.
	Zone string
	// Vendor, Product and Firmware name the device, from the inventory.
	Vendor, Product, Firmware string

	// Unverified marks an offline collection whose host did not match the
	// asset the responder named. It is a separate record: it copies nothing
	// from the claimed asset, and it is unknown, OT and out of scope.
	// Verified is true only for an asset that VerifyCollection matched: the
	// collection's hostname, FQDN and HostID agree with its inventory row.
	// Lookup sets nothing here: a client ID is not a host identity check.
	Verified   bool
	Unverified bool
	// ClaimedID is the asset_id the responder gave. Escape it for display.
	ClaimedID string
	// Mismatches names the checks that failed, from the Mismatch constants.
	Mismatches []string

	// RowOffset and RowLength are the byte span of the inventory row in the
	// file that Load read, without the line terminator. RowSHA256 is the
	// SHA-256 of those bytes, in lower case hex, and RowLine is the line
	// that the row starts on. They let a finding point at the raw row.
	// Only an Asset from Load has them.
	RowOffset, RowLength int64
	RowSHA256            string
	RowLine              int
}

// Observed is what a collection says about its own host. The endpoint may
// be compromised, so it confirms an identity and never sets one.
type Observed struct {
	Hostname string
	Fqdn     string
	HostID   string
}

// Mismatch names one failed identity check.
const (
	MismatchUnknownAsset = "asset_id not in the inventory"
	MismatchHostname     = "hostname differs from the inventory FQDN"
	MismatchFqdn         = "FQDN differs from the inventory"
	MismatchHostID       = "HostID differs from the inventory"
	MismatchNotEnrolled  = "inventory has no host_id for this asset"
)

// CollectionHostKey is the host key of an offline collection: each zip is its
// own host until verified, so collections never merge by name.
func CollectionHostKey(zipSHA256 string) string { return "collection:" + zipSHA256 }

// VerifyCollection resolves the host of an offline collection. claimedID is
// the asset_id the responder gives for the zip; seen is what the zip says
// about its host. The asset is returned, with hostKey, only when the
// hostname, the FQDN and the HostID all match its inventory row (ASCII case
// and a trailing dot ignored). Otherwise the result is an unverified host.
func (inv *Inventory) VerifyCollection(hostKey, claimedID string, seen Observed) Asset {
	unverified := func(m ...string) Asset {
		return Asset{HostKey: hostKey, Unverified: true, ClaimedID: claimedID, Mismatches: m}
	}
	if inv == nil {
		return unverified(MismatchUnknownAsset)
	}
	a, ok := inv.byID[claimedID]
	if !ok {
		return unverified(MismatchUnknownAsset)
	}
	var m []string
	if host, _, _ := strings.Cut(a.FQDN, "."); !asciiEqualFold(host, seen.Hostname) {
		m = append(m, MismatchHostname)
	}
	if !asciiEqualFold(trimDot(a.FQDN), trimDot(seen.Fqdn)) {
		m = append(m, MismatchFqdn)
	}
	switch {
	case a.HostID == "":
		m = append(m, MismatchNotEnrolled)
	case !asciiEqualFold(a.HostID, seen.HostID):
		m = append(m, MismatchHostID)
	}
	if len(m) > 0 {
		return unverified(m...)
	}
	a.HostKey = hostKey
	a.Verified = true
	return a.clone()
}

// Rejection records one inventory row that Load refused. Err names the rule
// and the column, never the cell's content.
type Rejection struct {
	Line int
	Err  error
}

// ClientHostKey is the host key of a Velociraptor client.
func ClientHostKey(clientID string) string { return "client:" + clientID }

// Inventory maps Velociraptor client IDs, asset IDs and addresses to assets.
type Inventory struct {
	// version is 2 or 3, from the header.
	version int
	// sha256 is the hash of every byte Load read, byte-order mark included.
	sha256   string
	byClient map[string]Asset
	byID     map[string]Asset
	byIP     map[netip.Addr]Asset
}

// Load reads an inventory CSV with the version 2 or version 3 header. A file
// that is not valid CSV, has the wrong header, is too large, or gives one
// address to two rows fails whole. A row with a bad value, or an asset ID,
// client ID, host ID or FQDN that another row also claims, is rejected; its
// asset stays unknown.
func Load(r io.Reader) (*Inventory, []Rejection, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxInventoryBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("asset: read inventory: %w", err)
	}
	if len(data) > MaxInventoryBytes {
		return nil, nil, fmt.Errorf("%w: more than %d bytes", ErrTooLarge, MaxInventoryBytes)
	}
	if !utf8.Valid(data) {
		return nil, nil, errors.New("asset: inventory is not valid UTF-8")
	}
	// Spreadsheet programs often save CSV with a UTF-8 byte-order mark.
	// The span offsets count from the start of the file, mark included.
	fileSHA256 := sha256Hex(data)
	body := bytes.TrimPrefix(data, []byte("\ufeff"))
	bom := int64(len(data) - len(body))
	data = body

	cr := csv.NewReader(bytes.NewReader(data))
	// The field count is set from the header, so a header of either version
	// is read before its width is known.
	head, err := cr.Read()
	if err != nil {
		return nil, nil, csvError(err)
	}
	if !slices.Equal(head, columns) && !slices.Equal(head, columnsV3) {
		return nil, nil, fmt.Errorf("asset: header is not the version 2 header %v or the version 3 header %v", columns, columnsV3)
	}
	cr.FieldsPerRecord = len(head)

	type candidate struct {
		line  int
		asset Asset
	}
	offset := cr.InputOffset() // the end of the previous record
	var (
		candidates []candidate
		rejected   []Rejection
		// Claims count every row, rejected or not: a row rejected for a typo
		// still says the client is something else, so the other claimant
		// must not win by default.
		clientClaims = map[string]int{}
		idClaims     = map[string]int{}
		hostIDClaims = map[string]int{}
		fqdnClaims   = map[string]int{}
		// An address claimed by two rows fails the whole file, because a
		// zone placed by address would be a guess. Each claim names its line.
		ipLines = map[netip.Addr]int{}
	)
	for {
		start := offset
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, csvError(err)
		}
		offset = cr.InputOffset()
		if len(candidates)+len(rejected) == MaxRows {
			return nil, nil, fmt.Errorf("%w: more than %d rows", ErrTooLarge, MaxRows)
		}
		line, _ := cr.FieldPos(0)
		// A version 2 row has no version 3 cells. Pad it so parseRow sees one
		// layout for both versions.
		if len(rec) < len(columnsV3) {
			rec = append(rec, make([]string, len(columnsV3)-len(rec))...)
		}
		// The ips cell is parsed once here and the result goes to parseRow.
		ips, ipsErr := parseIPs(rec[7])
		if ipsErr == nil {
			for _, ip := range ips {
				if first, dup := ipLines[ip]; dup {
					return nil, nil, fmt.Errorf("asset: ips appears on more than one row, lines %d and %d", first, line)
				}
				ipLines[ip] = line
			}
		}
		idClaims[rec[0]]++
		clientClaims[rec[1]]++
		fqdnClaims[asciiLower(trimDot(rec[2]))]++
		hostIDClaims[asciiLower(rec[6])]++
		a, err := parseRow(rec)
		if ipsErr != nil {
			err = ipsErr
		}
		if err != nil {
			rejected = append(rejected, Rejection{Line: line, Err: err})
			continue
		}
		a.IPs = ips
		rowStart, rowLen := rowSpan(data, start, offset)
		a.RowOffset, a.RowLength, a.RowLine = rowStart+bom, rowLen, line
		a.RowSHA256 = sha256Hex(data[rowStart : rowStart+rowLen])
		candidates = append(candidates, candidate{line: line, asset: a})
	}

	// An asset ID, client ID, host ID or FQDN claimed by two rows is
	// ambiguous: reject every claimant, so the asset stays unknown rather than
	// taking either row. Empty client and host IDs claim nothing.
	inv := &Inventory{
		version:  2,
		sha256:   fileSHA256,
		byClient: make(map[string]Asset, len(candidates)),
		byID:     make(map[string]Asset, len(candidates)),
		byIP:     make(map[netip.Addr]Asset, len(ipLines)),
	}
	for _, c := range candidates {
		switch {
		case c.asset.ClientID != "" && clientClaims[c.asset.ClientID] > 1:
			rejected = append(rejected, Rejection{Line: c.line, Err: errors.New("asset: client_id appears on more than one row")})
		case idClaims[c.asset.ID] > 1:
			rejected = append(rejected, Rejection{Line: c.line, Err: errors.New("asset: asset_id appears on more than one row")})
		case c.asset.HostID != "" && hostIDClaims[asciiLower(c.asset.HostID)] > 1:
			rejected = append(rejected, Rejection{Line: c.line, Err: errors.New("asset: host_id appears on more than one row")})
		case fqdnClaims[asciiLower(trimDot(c.asset.FQDN))] > 1:
			rejected = append(rejected, Rejection{Line: c.line, Err: errors.New("asset: fqdn appears on more than one row")})
		default:
			if c.asset.ClientID != "" {
				inv.byClient[c.asset.ClientID] = c.asset
			}
			inv.byID[c.asset.ID] = c.asset
			for _, ip := range c.asset.IPs {
				inv.byIP[ip] = c.asset
			}
		}
	}
	if len(head) == len(columnsV3) {
		inv.version = 3
	}
	slices.SortFunc(rejected, func(a, b Rejection) int { return a.Line - b.Line })
	return inv, rejected, nil
}

// Version returns the version of the header that Load read: 2 or 3. A
// version 2 inventory has no ips, zone, vendor, product or firmware column.
// A nil Inventory gives 0.
func (inv *Inventory) Version() int {
	if inv == nil {
		return 0
	}
	return inv.version
}

// rowSpan trims the empty lines before a record and the line terminator
// after it from the byte range that the CSV reader consumed. It removes one
// "\n" or "\r\n" at the end and no other "\r": a "\r" before that terminator
// belongs to the last cell, as the CSV reader reads it.
func rowSpan(data []byte, start, end int64) (offset, length int64) {
	for start < end {
		switch {
		case data[start] == '\n':
			start++
		case data[start] == '\r' && start+1 < end && data[start+1] == '\n':
			start += 2
		default:
			end = trimTerminator(data, start, end)
			return start, end - start
		}
	}
	return start, 0
}

// trimTerminator removes the line terminator at end. At the end of the file
// the CSV reader also drops one lone "\r", so the span does too.
func trimTerminator(data []byte, start, end int64) int64 {
	switch {
	case end > start && data[end-1] == '\n':
		end--
		if end > start && data[end-1] == '\r' {
			end--
		}
	case end == int64(len(data)) && end > start && data[end-1] == '\r':
		end--
	}
	return end
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// SHA256 returns the lowercase hex SHA-256 of every byte Load read, so it
// equals the hash of the file on disk. A nil Inventory gives "".
func (inv *Inventory) SHA256() string {
	if inv == nil {
		return ""
	}
	return inv.sha256
}

// Lookup returns the asset for a client ID. An unknown client, or a nil
// Inventory, gives an unknown asset: OT and out of scope.
func (inv *Inventory) Lookup(clientID string) Asset {
	if inv == nil {
		return Asset{HostKey: ClientHostKey(clientID), ClientID: clientID}
	}
	if a, ok := inv.byClient[clientID]; ok {
		a.HostKey = ClientHostKey(clientID)
		return a.clone()
	}
	return Asset{HostKey: ClientHostKey(clientID), ClientID: clientID}
}

// ByID returns a copy of the asset with the given inventory ID. A missing
// ID, or a nil Inventory, gives an unknown asset: OT and out of scope.
// The asset has no HostKey. The caller must set it before policy.Decide.
func (inv *Inventory) ByID(id string) Asset {
	if inv == nil {
		return Asset{ID: id}
	}
	if a, ok := inv.byID[id]; ok {
		return a.clone()
	}
	return Asset{ID: id}
}

// ByIP returns a copy of the asset that the inventory gives the address. An
// IPv4-mapped IPv6 address finds the IPv4 asset. The bool is false for an
// address no row gives, or for a nil Inventory. The asset has no HostKey.
func (inv *Inventory) ByIP(ip netip.Addr) (Asset, bool) {
	if inv == nil {
		return Asset{}, false
	}
	a, ok := inv.byIP[ip.Unmap()]
	if !ok {
		return Asset{}, false
	}
	return a.clone(), true
}

// All returns a copy of every accepted asset, sorted by ID. A nil Inventory
// gives no assets. The assets have no HostKey.
func (inv *Inventory) All() []Asset {
	if inv == nil {
		return nil
	}
	out := make([]Asset, 0, len(inv.byID))
	for _, a := range inv.byID {
		out = append(out, a.clone())
	}
	slices.SortFunc(out, func(a, b Asset) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// clone copies the address slice, so a caller cannot change the inventory
// through a returned Asset.
func (a Asset) clone() Asset {
	a.IPs = slices.Clone(a.IPs)
	return a
}

// parseIPs reads the ips cell: addresses separated by single spaces. An empty
// cell gives no addresses. Each address is unmapped and has no zone, so one
// host has one spelling for each address.
func parseIPs(cell string) ([]netip.Addr, error) {
	if cell == "" {
		return nil, nil
	}
	// Counting the spaces first bounds the work before any address is parsed.
	if strings.Count(cell, " ")+1 > maxIPsPerRow {
		return nil, fmt.Errorf("asset: ips has more than %d addresses", maxIPsPerRow)
	}
	var ips []netip.Addr
	seen := make(map[netip.Addr]struct{}, maxIPsPerRow)
	for field := range strings.SplitSeq(cell, " ") {
		ip, err := netip.ParseAddr(field)
		if err != nil || ip.Zone() != "" {
			return nil, errors.New("asset: ips invalid")
		}
		ip = ip.Unmap()
		if _, dup := seen[ip]; dup {
			return nil, errors.New("asset: ips repeats an address")
		}
		seen[ip] = struct{}{}
		ips = append(ips, ip)
	}
	return ips, nil
}

func parseRow(rec []string) (Asset, error) {
	id, client, fqdn, zoneClass, critical, inScope, hostID := rec[0], rec[1], rec[2], rec[3], rec[4], rec[5], rec[6]
	if !assetIDPattern.MatchString(id) {
		return Asset{}, errors.New("asset: asset_id invalid")
	}
	if client != "" && !clientIDPattern.MatchString(client) {
		return Asset{}, errors.New("asset: client_id invalid")
	}
	if hostID != "" && !hostIDPattern.MatchString(hostID) {
		return Asset{}, errors.New("asset: host_id invalid")
	}
	if !validFQDN(fqdn) {
		return Asset{}, errors.New("asset: fqdn invalid")
	}
	zone, vendor, product, firmware := rec[8], rec[9], rec[10], rec[11]
	textCells := []struct{ column, value string }{{"zone", zone}, {"vendor", vendor}, {"product", product}, {"firmware", firmware}}
	for _, cell := range textCells {
		if len(cell.value) > maxTextLen {
			return Asset{}, fmt.Errorf("asset: %s longer than %d bytes", cell.column, maxTextLen)
		}
	}
	// A zone cell is empty or a zone ID. Other text could name no register
	// zone, and the asset would lose its zone without notice.
	if zone != "" && !zonePattern.MatchString(zone) {
		return Asset{}, errors.New("asset: zone is not a zone ID (letters, digits, '.', '_' and '-', 1 to 64 bytes)")
	}
	a := Asset{
		ID: id, ClientID: client, FQDN: fqdn, HostID: hostID, Known: true,
		Zone: zone, Vendor: vendor, Product: product, Firmware: firmware,
	}

	// Exact tokens only. A near miss ("it", " IT") is a typo, and a typo
	// must not make an OT asset eligible for automatic action.
	switch zoneClass {
	case "IT":
		a.Class = ClassIT
	case "OT":
		a.Class = ClassOT
	default:
		return Asset{}, errors.New("asset: zone_class not IT or OT")
	}
	var err error
	if a.Critical, err = yesNo(critical, "critical"); err != nil {
		return Asset{}, err
	}
	if a.InScope, err = yesNo(inScope, "in_scope"); err != nil {
		return Asset{}, err
	}
	return a, nil
}

func yesNo(s, column string) (bool, error) {
	switch s {
	case "yes":
		return true, nil
	case "no":
		return false, nil
	}
	return false, fmt.Errorf("asset: %s not yes or no", column)
}

// validFQDN accepts an ASCII DNS name: labels of letters, digits, "-" and
// "_", with an optional trailing dot. The FQDN confirms identity, so a
// look-alike letter from another script must not pass for a real one.
func validFQDN(s string) bool {
	s = trimDot(s)
	if s == "" || len(s) > maxFQDNLen {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if !labelPattern.MatchString(label) {
			return false
		}
	}
	return true
}

func trimDot(s string) string { return strings.TrimSuffix(s, ".") }

// asciiLower folds ASCII letters only. Unicode folding would map the Kelvin
// sign to "k", so a look-alike name could match.
func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

func asciiEqualFold(a, b string) bool { return asciiLower(a) == asciiLower(b) }

// csvError keeps the line number of a CSV error and drops its text, which can
// quote the file.
func csvError(err error) error {
	if pe, ok := errors.AsType[*csv.ParseError](err); ok {
		return fmt.Errorf("asset: CSV error on line %d: %w", pe.Line, pe.Err)
	}
	if errors.Is(err, io.EOF) {
		return errors.New("asset: inventory is empty")
	}
	return fmt.Errorf("asset: read CSV: %w", err)
}
