// Package approval holds the trust roots of the response sink: the people
// list that names who may propose and who may approve.
package approval

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/oit-cyber/fiach/internal/envelope"
)

// Limits on the people list.
const (
	MaxPeopleBytes = 64 << 10
	MaxPeople      = 256
	maxNameBytes   = 64
)

const peopleFormat = "fiach.people.v1"

// Role is a set of duties. The zero value holds none.
type Role uint8

// Roles. A person may hold both.
const (
	RoleOperator Role = 1
	RoleApprover Role = 2
)

// Has reports whether r holds every duty in x.
func (r Role) Has(x Role) bool { return x != 0 && r&x == x }

// Person is one accepted row of the people list.
type Person struct {
	KeyID  string
	Name   string
	Roles  Role
	Public ed25519.PublicKey
}

// People is an accepted people list. It is never partly loaded.
type People struct {
	byKey  map[string]Person
	logKey ed25519.PublicKey
	sha256 string
}

// LogKey is the action log public key that the list binds.
func (p *People) LogKey() ed25519.PublicKey { return p.logKey }

// Key returns the person for a key ID.
func (p *People) Key(keyID string) (Person, bool) {
	if p == nil {
		return Person{}, false
	}
	person, ok := p.byKey[keyID]
	return person, ok
}

// SHA256 is the hex SHA-256 of the exact bytes that LoadPeople read.
func (p *People) SHA256() string { return p.sha256 }

// ErrPeople means the people list was refused. The text names the rule and
// the line, never the content of a cell.
var ErrPeople = errors.New("approval: people list refused")

func peopleErr(line int, rule string) error {
	if line == 0 {
		return fmt.Errorf("%w: %s", ErrPeople, rule)
	}
	return fmt.Errorf("%w: line %d: %s", ErrPeople, line, rule)
}

var (
	peopleHeader = []string{"key_id", "person", "roles", "public_key_hex"}
	hexKeyRE     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

var roleNames = map[string]Role{
	"operator":          RoleOperator,
	"approver":          RoleApprover,
	"operator+approver": RoleOperator | RoleApprover,
}

// LoadPeople parses the people list. It is a trust root, so any bad row
// rejects the whole file and the result is then nil. A list with no people is
// refused. The log_key line names the action log public key, which no person
// may hold. One name may sit on several keys, but two names that differ only
// by ASCII case are refused, because a later check compares names byte-exact.
//
// The reader accepts CRLF line ends and blank lines. This does not weaken the
// trust root, because the signature binds the SHA-256 of the raw bytes: a
// changed line end gives a different hash, so the signature check refuses it.
func LoadPeople(r io.Reader) (*People, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxPeopleBytes+1))
	if err != nil {
		return nil, peopleErr(0, "read failed")
	}
	if len(data) > MaxPeopleBytes {
		return nil, peopleErr(0, "file exceeds the size limit")
	}
	sum := sha256.Sum256(data)

	cr := csv.NewReader(bytes.NewReader(data))
	cr.FieldsPerRecord = -1 // checked per line kind below
	cr.LazyQuotes = false
	cr.ReuseRecord = false

	rec, err := cr.Read()
	if err != nil {
		return nil, peopleErr(1, "format line missing or malformed")
	}
	if len(rec) != 2 || rec[0] != "format" || rec[1] != peopleFormat {
		return nil, peopleErr(1, "format line is wrong")
	}
	rec, err = cr.Read()
	if err != nil {
		return nil, peopleErr(2, "log_key line missing or malformed")
	}
	if len(rec) != 2 || rec[0] != "log_key" || !hexKeyRE.MatchString(rec[1]) {
		return nil, peopleErr(2, "log_key line is wrong")
	}
	logKey, err := hex.DecodeString(rec[1])
	if err != nil {
		return nil, peopleErr(2, "log_key does not decode")
	}
	rec, err = cr.Read()
	if err != nil {
		return nil, peopleErr(3, "header missing or malformed")
	}
	if !equalStrings(rec, peopleHeader) {
		return nil, peopleErr(3, "header is wrong")
	}

	byKey := make(map[string]Person)
	folded := make(map[string]string)
	for {
		rec, err = cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			// FieldPos panics on an empty record, so take the line from the error.
			line := 0
			var pe *csv.ParseError
			if errors.As(err, &pe) {
				line = pe.StartLine
			}
			return nil, peopleErr(line, "malformed CSV")
		}
		line, _ := cr.FieldPos(0)
		if len(byKey) >= MaxPeople {
			return nil, peopleErr(line, "more rows than the limit")
		}
		person, rule := parsePerson(rec, logKey)
		if rule != "" {
			return nil, peopleErr(line, rule)
		}
		if _, dup := byKey[person.KeyID]; dup {
			return nil, peopleErr(line, "duplicate key_id")
		}
		fold := asciiFold(person.Name)
		if prev, seen := folded[fold]; seen && prev != person.Name {
			return nil, peopleErr(line, "person differs from an earlier person only by case")
		}
		folded[fold] = person.Name
		byKey[person.KeyID] = person
	}
	if len(byKey) == 0 {
		return nil, peopleErr(0, "no people")
	}
	return &People{byKey: byKey, logKey: logKey, sha256: hex.EncodeToString(sum[:])}, nil
}

// parsePerson checks one row. It returns the rule that failed, or "".
func parsePerson(rec []string, logKey []byte) (Person, string) {
	if len(rec) != len(peopleHeader) {
		return Person{}, "wrong column count"
	}
	keyID, name, roles, pubHex := rec[0], rec[1], rec[2], rec[3]
	if !hexKeyRE.MatchString(pubHex) {
		return Person{}, "public_key_hex is not 64 lowercase hex characters"
	}
	raw, err := hex.DecodeString(pubHex)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return Person{}, "public_key_hex does not decode to a key"
	}
	pub := ed25519.PublicKey(raw)
	if keyID != envelope.KeyID(pub) {
		return Person{}, "key_id does not match public_key_hex"
	}
	if bytes.Equal(pub, logKey) {
		return Person{}, "public_key_hex is the action log key"
	}
	if !validName(name) {
		return Person{}, "person must be 1 to 64 printable ASCII bytes with no edge or doubled spaces"
	}
	role, ok := roleNames[roles]
	if !ok {
		return Person{}, "roles is not a known role list"
	}
	return Person{KeyID: keyID, Name: name, Roles: role, Public: pub}, ""
}

func validName(s string) bool {
	if len(s) == 0 || len(s) > maxNameBytes {
		return false
	}
	// No edge or doubled spaces, so that a name cannot pass for another.
	if s[0] == ' ' || s[len(s)-1] == ' ' || strings.Contains(s, "  ") {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// asciiFold lowers ASCII letters only.
func asciiFold(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
