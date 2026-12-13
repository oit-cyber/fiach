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
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// Limits on the inventory file.
const (
	MaxInventoryBytes = 16 << 20
	MaxRows           = 200_000
	maxFQDNLen        = 253
)

// ErrTooLarge means the inventory is above MaxInventoryBytes or MaxRows.
var ErrTooLarge = errors.New("asset: inventory exceeds the size limit")

// columns is the version 2 header, in order.
var columns = []string{"asset_id", "client_id", "fqdn", "zone_class", "critical", "in_scope", "host_id"}

var (
	assetIDPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	clientIDPattern = regexp.MustCompile(`^C\.[0-9a-f]{16}$`)
	hostIDPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:{}-]{0,127}$`)
	labelPattern    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,63}$`)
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
	return a
}

// Rejection records one inventory row that Load refused. Err names the rule
// and the column, never the cell's content.
type Rejection struct {
	Line int
	Err  error
}

// ClientHostKey is the host key of a Velociraptor client.
func ClientHostKey(clientID string) string { return "client:" + clientID }

// Inventory maps Velociraptor client IDs to assets.
type Inventory struct {
	byClient map[string]Asset
	byID     map[string]Asset
}

// Load reads an inventory CSV (version 2 header). A file that is not valid
// CSV, has the wrong header, or is too large fails whole. A row with a bad
// value, or an asset ID, client ID, host ID or FQDN that another row also
// claims, is rejected; its asset stays unknown.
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
	data = bytes.TrimPrefix(data, []byte("\ufeff"))

	cr := csv.NewReader(bytes.NewReader(data))
	cr.FieldsPerRecord = len(columns)
	head, err := cr.Read()
	if err != nil {
		return nil, nil, csvError(err)
	}
	if !slices.Equal(head, columns) {
		return nil, nil, fmt.Errorf("asset: header is not the version 1 header %v", columns)
	}

	type candidate struct {
		line  int
		asset Asset
	}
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
	)
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, csvError(err)
		}
		if len(candidates)+len(rejected) == MaxRows {
			return nil, nil, fmt.Errorf("%w: more than %d rows", ErrTooLarge, MaxRows)
		}
		line, _ := cr.FieldPos(0)
		idClaims[rec[0]]++
		clientClaims[rec[1]]++
		fqdnClaims[asciiLower(trimDot(rec[2]))]++
		hostIDClaims[asciiLower(rec[6])]++
		a, err := parseRow(rec)
		if err != nil {
			rejected = append(rejected, Rejection{Line: line, Err: err})
			continue
		}
		candidates = append(candidates, candidate{line: line, asset: a})
	}

	// An asset ID, client ID, host ID or FQDN claimed by two rows is
	// ambiguous: reject every claimant, so the asset stays unknown rather than
	// taking either row. Empty client and host IDs claim nothing.
	inv := &Inventory{byClient: make(map[string]Asset, len(candidates)), byID: make(map[string]Asset, len(candidates))}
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
		}
	}
	slices.SortFunc(rejected, func(a, b Rejection) int { return a.Line - b.Line })
	return inv, rejected, nil
}

// Lookup returns the asset for a client ID. An unknown client, or a nil
// Inventory, gives an unknown asset: OT and out of scope.
func (inv *Inventory) Lookup(clientID string) Asset {
	if inv == nil {
		return Asset{HostKey: ClientHostKey(clientID), ClientID: clientID}
	}
	if a, ok := inv.byClient[clientID]; ok {
		a.HostKey = ClientHostKey(clientID)
		return a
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
		return a
	}
	return Asset{ID: id}
}

func parseRow(rec []string) (Asset, error) {
	id, client, fqdn, zone, critical, inScope, hostID := rec[0], rec[1], rec[2], rec[3], rec[4], rec[5], rec[6]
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
	a := Asset{ID: id, ClientID: client, FQDN: fqdn, HostID: hostID, Known: true}

	// Exact tokens only. A near miss ("it", " IT") is a typo, and a typo
	// must not make an OT asset eligible for automatic action.
	switch zone {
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
