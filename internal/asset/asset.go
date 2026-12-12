// Package asset loads the customer's asset inventory and classifies each
// asset as IT or OT.
//
// The rule that keeps OT safe lives here: an asset is IT only when its
// inventory row says exactly "IT". Anything else (an unknown client, a
// rejected row, a duplicate, the zero Asset) is OT and outside the authority
// scope, so the response policy refuses it or asks a person.
package asset

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"unicode"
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

// columns is the version 1 header, in order.
var columns = []string{"asset_id", "client_id", "fqdn", "zone_class", "critical", "in_scope"}

var (
	assetIDPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	clientIDPattern = regexp.MustCompile(`^C\.[0-9a-f]{16}$`)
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
}

// Load reads an inventory CSV (version 1 header). A file that is not valid
// CSV, has the wrong header, or is too large fails whole. A row with a bad
// value, or a client ID or asset ID that another row also claims, is
// rejected; its asset stays unknown.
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
		a, err := parseRow(rec)
		if err != nil {
			rejected = append(rejected, Rejection{Line: line, Err: err})
			continue
		}
		candidates = append(candidates, candidate{line: line, asset: a})
	}

	// A client or asset ID claimed by two rows is ambiguous: reject every
	// claimant, so the asset stays unknown rather than taking either row.
	inv := &Inventory{byClient: make(map[string]Asset, len(candidates))}
	for _, c := range candidates {
		switch {
		case clientClaims[c.asset.ClientID] > 1:
			rejected = append(rejected, Rejection{Line: c.line, Err: errors.New("asset: client_id appears on more than one row")})
		case idClaims[c.asset.ID] > 1:
			rejected = append(rejected, Rejection{Line: c.line, Err: errors.New("asset: asset_id appears on more than one row")})
		default:
			inv.byClient[c.asset.ClientID] = c.asset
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

func parseRow(rec []string) (Asset, error) {
	id, client, fqdn, zone, critical, inScope := rec[0], rec[1], rec[2], rec[3], rec[4], rec[5]
	if !assetIDPattern.MatchString(id) {
		return Asset{}, errors.New("asset: asset_id invalid")
	}
	if !clientIDPattern.MatchString(client) {
		return Asset{}, errors.New("asset: client_id invalid")
	}
	if !validFQDN(fqdn) {
		return Asset{}, errors.New("asset: fqdn invalid")
	}
	a := Asset{ID: id, ClientID: client, FQDN: fqdn, Known: true}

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

// validFQDN is loose on purpose: the FQDN is shown to people and never used
// to decide or to address a host. It only must not hold control characters.
func validFQDN(s string) bool {
	if s == "" || len(s) > maxFQDNLen {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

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
