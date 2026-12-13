package cve

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode/utf8"
)

// MaxAliasBytes limits the alias file. The file is operator input and is
// treated as hostile like every other input.
const MaxAliasBytes = 1 << 20

// ErrAliases means the alias file broke a rule. The error names the rule and
// the line number and never carries a cell.
var ErrAliases = errors.New("cve: invalid alias table")

var requiredAliasHeader = []string{"source", "publisher", "name", "cve_vendor", "cve_product"}

type aliasKey struct{ source, publisher, name string }

type aliasValue struct{ vendor, product string }

// Aliases maps a collected product name to the vendor and product names that
// the CVE data uses. The zero value and a nil pointer hold no entry.
type Aliases struct {
	m      map[aliasKey]aliasValue
	sha256 string
}

// SHA256 returns the lowercase hex SHA-256 of the exact bytes that LoadAliases
// read, or "" for a nil table. A consumer that stores a result of this table
// names the table by this digest.
func (a *Aliases) SHA256() string {
	if a == nil {
		return ""
	}
	return a.sha256
}

func aliasErr(line int, rule string) error {
	return fmt.Errorf("%w: line %d: %s", ErrAliases, line, rule)
}

// normalise is the one comparison form for names: lower case, no outer space.
func normalise(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// LoadAliases reads the alias table: the header
// `source,publisher,name,cve_vendor,cve_product`, then one row per alias.
// Every cell is required, except the publisher of a row whose source is
// debian or rhel: those sources give no publisher. It rejects the whole file
// on the first broken rule and repairs nothing.
func LoadAliases(r io.Reader) (*Aliases, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxAliasBytes+1))
	if err != nil {
		return nil, fmt.Errorf("cve: read alias table: %w", err)
	}
	if len(data) > MaxAliasBytes {
		return nil, fmt.Errorf("%w: file is larger than %d bytes", ErrAliases, MaxAliasBytes)
	}
	if err := scanAliasLines(data); err != nil {
		return nil, err
	}

	// The digest names the exact input bytes. A spreadsheet program often
	// saves CSV with a UTF-8 byte-order mark: the parse drops one mark, as
	// the inventory and zone loaders do.
	sum := sha256.Sum256(data)
	cr := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(data, []byte("\ufeff"))))
	cr.FieldsPerRecord = len(requiredAliasHeader)
	cr.ReuseRecord = true
	a := &Aliases{m: map[aliasKey]aliasValue{}, sha256: hex.EncodeToString(sum[:])}
	for n := 0; ; n++ {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			if n == 0 {
				return nil, aliasErr(1, "header missing")
			}
			return a, nil
		}
		if err != nil {
			line := 0
			if pe, ok := errors.AsType[*csv.ParseError](err); ok {
				line = pe.StartLine
			}
			return nil, aliasErr(line, "malformed CSV record")
		}
		line, _ := cr.FieldPos(0)
		if n == 0 {
			if !slices.Equal(rec, requiredAliasHeader) {
				return nil, aliasErr(line, "header differs from the required header")
			}
			continue
		}
		for i, c := range rec {
			if strings.TrimSpace(c) == "" && (i != 1 || !noPublisherSource(rec[0])) {
				return nil, aliasErr(line, "empty cell")
			}
			if strings.ContainsAny(c, "\r\n") {
				return nil, aliasErr(line, "cell holds a line break")
			}
		}
		k := aliasKey{normalise(rec[0]), normalise(rec[1]), normalise(rec[2])}
		if _, dup := a.m[k]; dup {
			return nil, aliasErr(line, "duplicate key")
		}
		// The CVE side keeps its spelling: only the comparison normalises.
		a.m[k] = aliasValue{vendor: strings.TrimSpace(rec[3]), product: strings.TrimSpace(rec[4])}
	}
}

// noPublisherSource reports whether a Software source gives no publisher:
// the Linux package sources of Custom.Fiach.Software. Only their alias rows
// may leave the publisher cell empty.
func noPublisherSource(source string) bool {
	switch normalise(source) {
	case "debian", "rhel":
		return true
	}
	return false
}

// scanAliasLines rejects bytes that the CSV reader would accept or skip
// silently: a blank line, a NUL byte and invalid UTF-8.
func scanAliasLines(data []byte) error {
	lines := bytes.Split(data, []byte{'\n'})
	for i, l := range lines {
		l = bytes.TrimSuffix(l, []byte{'\r'})
		last := i == len(lines)-1
		switch {
		case len(l) == 0 && !last:
			return aliasErr(i+1, "blank line")
		case bytes.IndexByte(l, 0) >= 0:
			return aliasErr(i+1, "NUL byte")
		case !utf8.Valid(l):
			return aliasErr(i+1, "invalid UTF-8")
		}
	}
	return nil
}

// Lookup returns the CVE vendor and product for a collected product. The
// three keys compare after lower case and trim.
func (a *Aliases) Lookup(source, publisher, name string) (vendor, product string, ok bool) {
	if a == nil {
		return "", "", false
	}
	v, ok := a.m[aliasKey{normalise(source), normalise(publisher), normalise(name)}]
	return v.vendor, v.product, ok
}
